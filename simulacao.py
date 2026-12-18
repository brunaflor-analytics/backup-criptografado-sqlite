#!/usr/bin/env python3
"""
Simulação 100% sintética: cria arquivos fictícios (incluindo um banco
SQLite fictício), faz backup criptografado, restaura em outra pasta e
confere a integridade arquivo a arquivo. Nenhum dado real é usado.
"""
import hashlib
import logging
import os
import sqlite3
import tempfile
from pathlib import Path

from backup_criptografado import fazer_backup, restaurar

SENHA_FICTICIA = b"senha-ficticia-da-simulacao"


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(message)s")
    with tempfile.TemporaryDirectory(prefix="simulacao_backup_") as td:
        base = Path(td)
        origem = base / "dados_ficticios"
        (origem / "relatorios").mkdir(parents=True)
        (origem / "relatorios" / "vendas_ficticias.csv").write_text(
            "loja_ficticia,valor_ficticio\nLoja A,100\nLoja B,200\n", encoding="utf-8")
        (origem / "anotacoes.txt").write_text(
            "Arquivo fictício criado só para esta simulação.\n", encoding="utf-8")
        db = origem / "banco_ficticio.db"
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE itens_ficticios (id INTEGER, nome TEXT)")
        con.executemany("INSERT INTO itens_ficticios VALUES (?, ?)",
                        [(1, "item fictício 1"), (2, "item fictício 2")])
        con.commit()
        con.close()

        destino = base / "backups"
        arquivo = fazer_backup([origem], destino, SENHA_FICTICIA,
                               retencao_dias=7, iteracoes=100_000)
        print(f"Backup gerado: {arquivo.name} ({arquivo.stat().st_size} bytes)")

        restaurado = base / "restaurado"
        n = restaurar(arquivo, restaurado, SENHA_FICTICIA)
        for rel in ["relatorios/vendas_ficticias.csv", "anotacoes.txt"]:
            original = origem / rel
            volta = restaurado / "dados_ficticios" / rel
            assert _sha256(original) == _sha256(volta), rel
            print(f"Integridade OK: {rel}")
        con = sqlite3.connect(restaurado / "dados_ficticios" / "banco_ficticio.db")
        linhas = con.execute("SELECT COUNT(*) FROM itens_ficticios").fetchone()[0]
        con.close()
        assert linhas == 2
        print(f"Integridade OK: banco_ficticio.db ({linhas} linhas fictícias)")
        print(f"Simulação concluída: {n} arquivos restaurados e verificados.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
