import os
import sqlite3
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from backup_criptografado import (ErroBackup, _extrair_seguro,
                                  aplicar_retencao, criptografar,
                                  descriptografar, fazer_backup, restaurar)

SENHA = b"senha-de-teste"
ITER = 20_000  # baixo só para o teste rodar rápido


class TestCriptografia(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.base = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_criptografar_e_descriptografar(self):
        origem = self.base / "a.txt"
        origem.write_text("conteúdo fictício", encoding="utf-8")
        enc, volta = self.base / "a.enc", self.base / "volta.txt"
        criptografar(origem, enc, SENHA, ITER)
        self.assertNotIn("conteúdo fictício".encode(), enc.read_bytes())
        descriptografar(enc, volta, SENHA)
        self.assertEqual(volta.read_text(encoding="utf-8"), "conteúdo fictício")

    def test_salt_diferente_a_cada_arquivo(self):
        origem = self.base / "a.txt"
        origem.write_text("mesmo conteúdo", encoding="utf-8")
        e1, e2 = self.base / "1.enc", self.base / "2.enc"
        criptografar(origem, e1, SENHA, ITER)
        criptografar(origem, e2, SENHA, ITER)
        self.assertNotEqual(e1.read_bytes(), e2.read_bytes())

    def test_senha_errada_e_recusada(self):
        origem = self.base / "a.txt"
        origem.write_text("segredo fictício", encoding="utf-8")
        enc = self.base / "a.enc"
        criptografar(origem, enc, SENHA, ITER)
        with self.assertRaises(ErroBackup):
            descriptografar(enc, self.base / "volta.txt", b"senha-errada")

    def test_adulteracao_e_detectada(self):
        origem = self.base / "a.txt"
        origem.write_text("segredo fictício", encoding="utf-8")
        enc = self.base / "a.enc"
        criptografar(origem, enc, SENHA, ITER)
        dados = bytearray(enc.read_bytes())
        dados[-1] ^= 0x01
        enc.write_bytes(bytes(dados))
        with self.assertRaises(ErroBackup):
            descriptografar(enc, self.base / "volta.txt", SENHA)


class TestBackupRestauracao(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.base = Path(self.td.name)
        self.origem = self.base / "dados"
        self.origem.mkdir()
        (self.origem / "arquivo.txt").write_text("fictício", encoding="utf-8")
        con = sqlite3.connect(self.origem / "banco.db")
        con.execute("CREATE TABLE t (id INTEGER)")
        con.execute("INSERT INTO t VALUES (1)")
        con.commit()
        con.close()
        (self.origem / ".env").write_text("SEGREDO=ficticio", encoding="utf-8")

    def tearDown(self):
        self.td.cleanup()

    def test_backup_e_restauracao_com_integridade(self):
        arquivo = fazer_backup([self.origem], self.base / "backups",
                               SENHA, iteracoes=ITER)
        destino = self.base / "restaurado"
        n = restaurar(arquivo, destino, SENHA)
        self.assertEqual(n, 2)  # arquivo.txt + banco.db (.env fica fora)
        self.assertFalse((destino / "dados" / ".env").exists())
        con = sqlite3.connect(destino / "dados" / "banco.db")
        self.assertEqual(con.execute("SELECT COUNT(*) FROM t").fetchone()[0], 1)
        con.close()

    def test_restauracao_com_senha_errada_falha(self):
        arquivo = fazer_backup([self.origem], self.base / "backups",
                               SENHA, iteracoes=ITER)
        with self.assertRaises(ErroBackup):
            restaurar(arquivo, self.base / "restaurado", b"outra-senha")

    def test_retencao_nunca_apaga_o_mais_recente(self):
        pasta = self.base / "backups"
        pasta.mkdir()
        velho = pasta / "backup_2020-01-01_00-00-00.tar.gz.enc"
        novo = pasta / "backup_2020-01-02_00-00-00.tar.gz.enc"
        velho.write_bytes(b"x")
        novo.write_bytes(b"x")
        antigo = time.time() - 30 * 86400
        os.utime(velho, (antigo, antigo))
        os.utime(novo, (antigo, antigo))
        self.assertEqual(aplicar_retencao(pasta, "backup", 7), 1)
        self.assertTrue(novo.exists())
        self.assertFalse(velho.exists())

    def test_tar_slip_e_bloqueado(self):
        pacote = self.base / "malicioso.tar.gz"
        fora = self.base / "fora.txt"
        fora.write_text("x", encoding="utf-8")
        with tarfile.open(pacote, "w:gz") as tar:
            tar.add(fora, arcname="../fora.txt")
        with self.assertRaises(ErroBackup):
            _extrair_seguro(pacote, self.base / "destino")


if __name__ == "__main__":
    unittest.main()
