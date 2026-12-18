#!/usr/bin/env python3
"""
Backup criptografado de pastas e bancos SQLite.

Fluxo: snapshot consistente dos bancos SQLite -> tar.gz com manifesto
SHA-256 -> AES-256-CBC (OpenSSL, PBKDF2, salt aleatório por arquivo)
-> HMAC-SHA256 (encrypt-then-MAC) -> teste de restauração -> retenção.

A senha nunca vem da linha de comando: vem da variável de ambiente
BACKUP_PASSWORD ou de um arquivo fora do repositório apontado por
BACKUP_KEY_FILE (permissão 600). O destino é uma pasta local; em um
ambiente real, essa pasta pode ser sincronizada pela ferramenta de
nuvem de preferência, fora deste código.
"""
from __future__ import annotations

import argparse
import base64
import fnmatch
import hashlib
import hmac
import json
import logging
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

MAGIC = b"BKUP1\n"
ITERACOES_PADRAO = 600_000
EXCLUIR_PADRAO = ["__pycache__", "*.pyc", ".env", "*.key", "*.pem",
                  "*-wal", "*-shm", "*-journal"]
log = logging.getLogger("backup_criptografado")


class ErroBackup(Exception):
    """Erro esperado do fluxo de backup/restauração."""


# ------------------------------------------------------------------ senha
def obter_senha() -> bytes:
    """Senha por ambiente ou arquivo externo. Nunca por argumento."""
    senha = os.environ.get("BACKUP_PASSWORD")
    if senha:
        return senha.encode()
    caminho = os.environ.get("BACKUP_KEY_FILE")
    if caminho:
        p = Path(caminho).expanduser()
        if not p.is_file():
            raise ErroBackup(f"arquivo de senha não encontrado: {p}")
        if os.name == "posix" and (p.stat().st_mode & 0o077):
            log.warning("arquivo de senha com permissão ampla; use chmod 600")
        dados = p.read_bytes().strip()
        if dados:
            return dados
    raise ErroBackup(
        "defina BACKUP_PASSWORD ou BACKUP_KEY_FILE (arquivo fora do repositório)")


# ------------------------------------------------------------------ cripto
def _chave_hmac(senha: bytes, salt: bytes, iteracoes: int) -> bytes:
    # Derivação separada da do OpenSSL, com separação de domínio no salt.
    return hashlib.pbkdf2_hmac("sha256", senha, b"hmac:" + salt, iteracoes)


def _openssl(args: list[str], senha: bytes) -> None:
    env = dict(os.environ, _BKUP_PASS=senha.decode())
    r = subprocess.run(["openssl", *args, "-pass", "env:_BKUP_PASS"],
                       env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise ErroBackup(f"openssl falhou: {r.stderr.strip()[:300]}")


def criptografar(origem: Path, destino: Path, senha: bytes,
                 iteracoes: int = ITERACOES_PADRAO) -> None:
    salt = secrets.token_bytes(16)
    with tempfile.TemporaryDirectory() as td:
        cifrado = Path(td) / "cifrado.bin"
        _openssl(["enc", "-aes-256-cbc", "-salt", "-S", salt[:8].hex(),  # openssl enc usa salt de 8 bytes
                  "-pbkdf2", "-iter", str(iteracoes), "-md", "sha256",
                  "-in", str(origem), "-out", str(cifrado)], senha)
        corpo = cifrado.read_bytes()
    cabecalho = {"versao": 1, "algoritmo": "AES-256-CBC", "kdf": "PBKDF2-HMAC-SHA256",
                 "iteracoes": iteracoes,
                 "salt": base64.b64encode(salt).decode()}
    cab_bytes = json.dumps(cabecalho, sort_keys=True).encode()
    mac = hmac.new(_chave_hmac(senha, salt, iteracoes),
                   MAGIC + cab_bytes + b"\n" + corpo, hashlib.sha256).hexdigest()
    cabecalho["hmac_sha256"] = mac
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_bytes(MAGIC + json.dumps(cabecalho, sort_keys=True).encode()
                        + b"\n" + corpo)
    if os.name == "posix":
        destino.chmod(0o600)


def descriptografar(origem: Path, destino: Path, senha: bytes) -> None:
    dados = origem.read_bytes()
    if not dados.startswith(MAGIC):
        raise ErroBackup("formato não reconhecido")
    linha, _, corpo = dados[len(MAGIC):].partition(b"\n")
    try:
        cab = json.loads(linha)
        salt = base64.b64decode(cab["salt"])
        iteracoes = int(cab["iteracoes"])
        mac_esperado = cab.pop("hmac_sha256")
    except (ValueError, KeyError) as e:
        raise ErroBackup("cabeçalho inválido") from e
    cab_bytes = json.dumps(cab, sort_keys=True).encode()
    mac = hmac.new(_chave_hmac(senha, salt, iteracoes),
                   MAGIC + cab_bytes + b"\n" + corpo, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, mac_esperado):
        raise ErroBackup("integridade/autenticação falhou "
                         "(senha errada ou arquivo adulterado)")
    with tempfile.TemporaryDirectory() as td:
        cifrado = Path(td) / "cifrado.bin"
        cifrado.write_bytes(corpo)
        _openssl(["enc", "-d", "-aes-256-cbc", "-S", salt[:8].hex(), "-pbkdf2",
                  "-iter", str(iteracoes), "-md", "sha256",
                  "-in", str(cifrado), "-out", str(destino)], senha)


# ------------------------------------------------------------------ coleta
def _excluido(nome: str, padroes: list[str]) -> bool:
    return any(fnmatch.fnmatch(nome, p) for p in padroes)


def _eh_sqlite(p: Path) -> bool:
    try:
        with open(p, "rb") as fh:
            return fh.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def snapshot_sqlite(origem: Path, destino: Path) -> None:
    """Cópia consistente pela API de backup do SQLite + integrity_check."""
    destino.parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(f"file:{origem}?mode=ro", uri=True, timeout=60)
    dst = sqlite3.connect(str(destino))
    try:
        src.backup(dst)
        ok = dst.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        dst.close()
        src.close()
    if ok != "ok":
        raise ErroBackup(f"integrity_check falhou em {origem.name}: {ok}")


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for bloco in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(bloco)
    return h.hexdigest()


def montar_pacote(fontes: list[Path], pacote: Path,
                  excluir: list[str]) -> dict:
    """Copia as fontes para staging (SQLite via snapshot) e gera tar.gz
    com manifesto SHA-256 de cada arquivo."""
    manifesto: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as td:
        stage = Path(td) / "stage"
        for fonte in fontes:
            if not fonte.is_dir():
                raise ErroBackup(f"pasta de origem não encontrada: {fonte}")
            for dirpath, dirnames, filenames in os.walk(fonte):
                dirnames[:] = [d for d in dirnames if not _excluido(d, excluir)]
                for nome in filenames:
                    if _excluido(nome, excluir):
                        continue
                    origem = Path(dirpath) / nome
                    if origem.is_symlink():
                        continue
                    rel = Path(fonte.name) / origem.relative_to(fonte)
                    destino = stage / rel
                    destino.parent.mkdir(parents=True, exist_ok=True)
                    if _eh_sqlite(origem):
                        snapshot_sqlite(origem, destino)
                    else:
                        shutil.copy2(origem, destino)
                    manifesto[rel.as_posix()] = _sha256(destino)
        (stage / "manifesto.json").write_text(
            json.dumps(manifesto, indent=2, sort_keys=True), encoding="utf-8")
        with tarfile.open(pacote, "w:gz") as tar:
            tar.add(stage, arcname=".")
    return manifesto


def _extrair_seguro(pacote: Path, destino: Path) -> None:
    """Extrai bloqueando tar-slip (caminhos fora do destino e links)."""
    destino.mkdir(parents=True, exist_ok=True)
    base = destino.resolve()
    with tarfile.open(pacote, "r:gz") as tar:
        for membro in tar.getmembers():
            alvo = (base / membro.name).resolve()
            if alvo != base and base not in alvo.parents:
                raise ErroBackup(f"caminho inseguro no pacote: {membro.name}")
            if membro.issym() or membro.islnk():
                raise ErroBackup(f"link não permitido no pacote: {membro.name}")
        tar.extractall(base, filter="data")  # membros já validados acima


def verificar_manifesto(pasta: Path) -> int:
    manifesto = json.loads((pasta / "manifesto.json").read_text(encoding="utf-8"))
    for rel, esperado in manifesto.items():
        arquivo = pasta / rel
        if not arquivo.is_file() or _sha256(arquivo) != esperado:
            raise ErroBackup(f"integridade falhou: {rel}")
    return len(manifesto)


# ------------------------------------------------------------------ fluxo
def fazer_backup(fontes: list[Path], destino_dir: Path, senha: bytes,
                 retencao_dias: int = 7, prefixo: str = "backup",
                 iteracoes: int = ITERACOES_PADRAO) -> Path:
    destino_dir.mkdir(parents=True, exist_ok=True)
    carimbo = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    final = destino_dir / f"{prefixo}_{carimbo}.tar.gz.enc"
    with tempfile.TemporaryDirectory() as td:
        pacote = Path(td) / "pacote.tar.gz"
        manifesto = montar_pacote(fontes, pacote, EXCLUIR_PADRAO)
        criptografar(pacote, final, senha, iteracoes)
        # Teste de restauração antes de considerar o backup válido.
        volta = Path(td) / "volta.tar.gz"
        descriptografar(final, volta, senha)
        extraido = Path(td) / "extraido"
        _extrair_seguro(volta, extraido)
        n = verificar_manifesto(extraido)
    log.info("backup OK: %s (%d arquivos, teste de restauração OK)",
             final.name, n)
    aplicar_retencao(destino_dir, prefixo, retencao_dias)
    return final


def aplicar_retencao(destino_dir: Path, prefixo: str, retencao_dias: int) -> int:
    """Apaga backups antigos do prefixo, nunca o mais recente.
    Só deve ser chamada depois de um backup novo concluído."""
    arquivos = sorted(destino_dir.glob(f"{prefixo}_*.tar.gz.enc"))
    if len(arquivos) <= 1:
        return 0
    limite = datetime.now() - timedelta(days=retencao_dias)
    apagados = 0
    for arquivo in arquivos[:-1]:  # o mais recente nunca é apagado
        if datetime.fromtimestamp(arquivo.stat().st_mtime) < limite:
            arquivo.unlink()
            apagados += 1
            log.info("retenção: apagado %s", arquivo.name)
    return apagados


def restaurar(arquivo_enc: Path, destino: Path, senha: bytes) -> int:
    with tempfile.TemporaryDirectory() as td:
        pacote = Path(td) / "pacote.tar.gz"
        descriptografar(arquivo_enc, pacote, senha)
        _extrair_seguro(pacote, destino)
    n = verificar_manifesto(destino)
    log.info("restauração OK: %d arquivos íntegros em %s", n, destino)
    return n


def carregar_config(caminho: Path) -> dict:
    return json.loads(caminho.read_text(encoding="utf-8"))


def main(argv=None) -> int:
    logging.basicConfig(level=logging.INFO,
                        format="[%(asctime)s] %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="comando", required=True)
    p_bkp = sub.add_parser("backup", help="gera um backup criptografado")
    p_bkp.add_argument("--config", required=True)
    p_res = sub.add_parser("restaurar", help="restaura um backup")
    p_res.add_argument("arquivo")
    p_res.add_argument("--destino", required=True)
    args = parser.parse_args(argv)
    try:
        senha = obter_senha()
        if args.comando == "backup":
            cfg = carregar_config(Path(args.config))
            fontes = [Path(p).expanduser() for p in cfg["fontes"]]
            destino = Path(os.environ.get("BACKUP_DESTINO", cfg["destino"])).expanduser()
            fazer_backup(fontes, destino, senha,
                         retencao_dias=int(cfg.get("retencao_dias", 7)),
                         prefixo=cfg.get("prefixo", "backup"))
        else:
            restaurar(Path(args.arquivo), Path(args.destino), senha)
    except ErroBackup as e:
        log.error("%s", e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
