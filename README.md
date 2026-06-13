# SMB Scanner - Descoberta e Teste de Vulnerabilidades SMB

Ferramenta em Python para enumeração, descoberta e teste de vulnerabilidades em servidores SMB.  
Desenvolvida para uso em **pentest autorizado, CTF e laboratórios de segurança**.

---

## Funcionalidades

- Verificação de portas SMB (139 e 445)
- Coleta de informações do servidor (hostname, OS, dialeto SMB, assinatura)
- Detecção automática de versão Windows e alerta de sistemas **EOL (End of Life)**
- Query NetBIOS (porta 137)
- Detecção de vulnerabilidades:
  - **MS17-010 (EternalBlue / CVE-2017-0143)** — via impacket + nmap NSE
  - **CVE-2020-0796 (SMBGhost)** — SMBv3 Remote Code Execution
  - **SMB Relay** — detecção de signing desabilitado
  - Scripts NSE adicionais (MS08-067, MS10-054, MS10-061, etc.)
- Teste de acesso anônimo / null session (5 métodos)
- Listagem de compartilhamentos e arquivos (recursivo)
- Tentativa de shares por nome quando listagem é negada
- Brute force com credenciais comuns + suporte a wordlists
- Enumeração de usuários via RPC (`rpcclient`)
- Auto-enumeração com ferramentas externas (`crackmapexec`, `smbmap`, `enum4linux-ng`)
- Lançamento de ataque SMB Relay via `tmux` (Responder + ntlmrelayx)
- Sugestões automáticas de próximos passos

---

## Instalação

```bash
# Requisitos
pip install impacket

# Ferramentas externas (já presentes no Kali Linux)
apt install nmap smbclient rpcclient crackmapexec smbmap enum4linux-ng responder tmux
```

---

## Uso

```bash
python3 smb_scanner.py <IP> [opcoes]
```

### Exemplos

```bash
# Scan completo
python3 smb_scanner.py 192.168.1.10

# Sem verificação de vulnerabilidades (mais rápido)
python3 smb_scanner.py 192.168.1.10 --no-vuln

# Login com credenciais conhecidas
python3 smb_scanner.py 192.168.1.10 --user administrator --password Password1

# Spray de senhas com wordlists
python3 smb_scanner.py 192.168.1.10 \
  --userlist users.txt \
  --passlist /usr/share/wordlists/rockyou.txt \
  --no-vuln

# Auto-enumerar com ferramentas externas após o scan
python3 smb_scanner.py 192.168.1.10 --auto-enum

# Lançar SMB Relay automaticamente (requer tmux)
python3 smb_scanner.py 192.168.1.10 --relay --iface eth0

# Scan completo com tudo
python3 smb_scanner.py 192.168.1.10 --auto-enum --relay --depth 3
```

### Opções

| Flag | Descrição |
|------|-----------|
| `--no-vuln` | Pula verificação de vulnerabilidades |
| `--no-brute` | Pula brute force de credenciais |
| `--depth N` | Profundidade de listagem de arquivos (padrão: 2) |
| `--user USER` | Usuário para login direto |
| `--password PASS` | Senha para login direto |
| `--userlist FILE` | Arquivo com lista de usuários |
| `--passlist FILE` | Arquivo com lista de senhas |
| `--auto-enum` | Roda crackmapexec + smbmap + enum4linux-ng automaticamente |
| `--relay` | Lança SMB Relay via tmux (Responder + ntlmrelayx) |
| `--iface IFACE` | Interface de rede para o Responder (padrão: eth0) |

---

## Exemplo de Output

```
[*] Verificando portas SMB em 192.168.1.10...
  [+] Porta 445/tcp (SMB direto) - ABERTA

[*] Coletando informacoes SMB...
  [+] Servidor SMB respondeu
      Host:       WIN-ABC123
      SO:         Windows 7 SP1 (build 7601) [EOL!]
      [!!!] Sistema fora de suporte - sem patches de seguranca!
      Dialeto:    SMB2.1 (0x0210)
      Assinatura: NAO obrigatorio

[*] Verificando MS17-010 via impacket...
  [!!!] MS17-010 VULNERAVEL! (STATUS_OBJECT_NAME_NOT_FOUND)
        CVE-2017-0144 / EternalBlue detectado

==============================================================
  RESUMO
==============================================================
  MS17-010 (EBlue):    VULNERAVEL!
  SMB Relay:           POSSIVEL (signing desabilitado)
  Acesso anonimo:      SIM
==============================================================

  Proximos passos sugeridos:
  [!!!] EternalBlue confirmado:
        msfconsole -q -x "use exploit/windows/smb/ms17_010_eternalblue; ..."
```

---

## Teste Isolado de Acesso Anônimo

```bash
python3 test_anon.py <IP>

smbclient //192.168.1.10/C$ -N                         
smbclient //192.168.1.10/ADMIN$ -N                     
smbclient //192.168.1.10/Users -N                         
smbclient //192.168.1.10/Public -N                        
smbclient //192.168.1.10/Dados -N  
```

Testa 5 métodos de acesso anônimo e mostra resultado detalhado com shares acessíveis.

---

## Vulnerabilidades Detectadas

| CVE | Nome | Descrição |
|-----|------|-----------|
| CVE-2017-0143/0144 | EternalBlue (MS17-010) | RCE sem autenticação via SMBv1 |
| CVE-2020-0796 | SMBGhost | RCE via SMBv3 compression (Win 10 1903/1909) |
| — | SMB Relay | Relay de hashes NTLM quando signing está desabilitado |
| CVE-2010-0020 | MS10-054 | SMB pool overflow |
| CVE-2010-2729 | MS10-061 | Print Spooler RCE via SMB |

---

## Sistemas Detectados como EOL

O scanner alerta automaticamente para sistemas sem suporte:

- Windows XP / Server 2003
- Windows Vista / Server 2008
- Windows 7 / Server 2008 R2
- Windows 8 / Server 2012
- Windows 8.1 / Server 2012 R2

---

## Requisitos

- Python 3.8+
- [impacket](https://github.com/fortra/impacket)
- nmap (com scripts NSE)
- Kali Linux (recomendado) ou qualquer distro Linux com as ferramentas acima

---

## Aviso Legal

> Esta ferramenta é destinada exclusivamente para uso em:
> - Redes e sistemas **com autorização explícita**
> - Ambientes de **CTF (Capture The Flag)**
> - **Laboratórios de segurança** próprios
> - Atividades de **pentest com contrato**
>
> O uso não autorizado contra sistemas de terceiros é **ilegal** e sujeito a penalidades criminais.  
> Os autores não se responsabilizam pelo uso indevido desta ferramenta.

---

## Autor

**mourafuseti** — [@mourafuseti](https://github.com/mourafuseti)
