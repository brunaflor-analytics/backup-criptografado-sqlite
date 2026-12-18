# Backup Criptografado

Construí este projeto para resolver um problema simples de enunciar e fácil de errar: ter cópia dos dados não basta se a cópia fica legível para quem tiver acesso ao destino, ou se ninguém sabe se ela realmente restaura. Aqui, cada backup nasce criptografado, é testado por restauração antes de ser considerado válido e só então a retenção apaga os antigos — nunca apagar o antigo sem ter o novo confirmado.

Esta é uma versão consolidada e genérica da abordagem que uso: pastas e bancos SQLite entram no mesmo fluxo, com configuração externa e dados de exemplo fictícios.

## Como funciona

1. **Coleta consistente.** Arquivos comuns são copiados para uma área temporária. Bancos SQLite não são copiados "a quente": uso a API de backup do próprio SQLite, seguida de `PRAGMA integrity_check`, para a cópia ser consistente mesmo com o sistema em uso. Arquivos `-wal`, `-shm` e `-journal` ficam fora.
2. **Manifesto de integridade.** Gero um `manifesto.json` com o SHA-256 de cada arquivo e empacoto tudo em `tar.gz`. Segredos locais (`.env`, chaves) são excluídos por padrão.
3. **Criptografia.** O pacote é criptografado com AES-256-CBC via OpenSSL, com salt aleatório por arquivo e chave derivada da senha com PBKDF2-HMAC-SHA256 (600 mil iterações). Sobre o resultado aplico HMAC-SHA256 (encrypt-then-MAC), com chave derivada separadamente: senha errada ou qualquer adulteração são detectadas antes de descriptografar.
4. **Teste de restauração.** Logo após gerar, descriptografo o arquivo, extraio com proteção contra caminhos fora do destino (tar-slip) e confiro o manifesto arquivo a arquivo. Se algo falhar, o backup não é dado como válido.
5. **Retenção.** Com o backup novo confirmado, apago os arquivos do mesmo prefixo mais antigos que o prazo configurado — e nunca o mais recente.

O destino é uma pasta local configurável. Em um ambiente real, sincronizar essa pasta para fora do servidor (nuvem, outro disco, outra máquina) fica a cargo da ferramenta de preferência de quem opera; o que sai daqui já sai criptografado.

## Criptografia, em detalhe

- **Algoritmo/modo:** AES-256-CBC (OpenSSL). O IV é derivado da senha com o salt, único por arquivo, então o mesmo conteúdo gera arquivos diferentes a cada execução.
- **Derivação de chave:** PBKDF2-HMAC-SHA256, 600 mil iterações, salt aleatório por arquivo guardado no cabeçalho.
- **Integridade/autenticidade:** HMAC-SHA256 sobre cabeçalho e texto cifrado, verificado antes da descriptografia, mais o manifesto SHA-256 interno conferido na restauração.
- **Senha:** nunca por linha de comando (apareceria na lista de processos). Vem da variável de ambiente `BACKUP_PASSWORD` ou de um arquivo fora do repositório apontado por `BACKUP_KEY_FILE`, com permissão `600`. Sem a senha, não há restauração — ela precisa de cópia guardada em local seguro, separado dos backups.

## Como rodar a simulação

A simulação usa dados 100% fictícios (um CSV, um texto e um banco SQLite inventados), faz o backup, restaura em outra pasta e confere a integridade:

```bash
python3 simulacao.py
```

Saída esperada: backup gerado, integridade OK nos três arquivos fictícios e a confirmação dos arquivos restaurados e verificados.

## Como usar de verdade

Copie `config.example.json` para `config.json` (fora do versionamento), ajuste pastas de origem, destino e retenção, e defina a senha no ambiente:

```bash
export BACKUP_KEY_FILE=/caminho/fora/do/repositorio/chave.txt
python3 backup_criptografado.py backup --config config.json
python3 backup_criptografado.py restaurar backups/backup_AAAA-MM-DD_HH-MM-SS.tar.gz.enc --destino /caminho/restaurado
```

Para agendar, uso o agendador do sistema operacional (cron/systemd no Linux) chamando o comando de backup e monitorando o código de saída: qualquer falha termina com erro, sem apagar backups antigos.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

Cobrem criptografar/descriptografar, salt diferente por arquivo, senha errada recusada, adulteração detectada, backup e restauração com integridade (incluindo SQLite e exclusão de `.env`), retenção preservando o mais recente e bloqueio de tar-slip.

## Limitações

- Depende do binário `openssl` no sistema; o restante é só biblioteca padrão do Python.
- CBC com HMAC é uma construção clássica e correta quando o MAC é verificado antes de descriptografar, como faço aqui; para um projeto novo do zero, um modo autenticado (AES-GCM ou ChaCha20-Poly1305) seria a escolha mais direta.
- A senha é única por conjunto de backups: quem a obtém lê todos. Rotação exige recriptografar ou manter senhas por período, o que este projeto não automatiza.
- Retenção é só por idade; não implemento esquema avô-pai-filho nem cópias imutáveis contra ransomware.
- O teste de restauração valida o arquivo recém-gerado; testar periodicamente a restauração de backups antigos, em máquina separada, continua sendo responsabilidade de quem opera.

## Segurança

- Nenhuma senha, chave ou caminho real neste repositório: configuração de exemplo é fictícia e o `.gitignore` bloqueia chaves, `.env`, backups e bancos.
- Arquivo criptografado é gravado com permissão `600`; a senha não aparece em argumentos de processo.
- Extração valida cada caminho do pacote e recusa links, para um pacote adulterado não escrever fora do destino.
- Backup criptografado protege confidencialidade e integridade; disponibilidade continua exigindo cópia fora do servidor e teste de restauração periódico.
