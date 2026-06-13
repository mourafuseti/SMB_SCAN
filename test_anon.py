#!/usr/bin/env python3
"""
Teste isolado de acesso anonimo SMB
Uso: python3 test_anon.py <IP>
"""
import sys
from impacket.smbconnection import SMBConnection

R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"
C = "\033[96m"; W = "\033[0m"; BOLD = "\033[1m"

def test_anon(ip):
    credentials = [
        ("",          "",          "Null session"),
        ("anonymous", "",          "anonymous / sem senha"),
        ("anonymous", "anonymous", "anonymous / anonymous"),
        ("guest",     "",          "guest / sem senha"),
        ("guest",     "guest",     "guest / guest"),
    ]

    print(f"\n{BOLD}Testando acesso anonimo em {C}{ip}{W}\n")
    print(f"  {'USUARIO':<12} {'SENHA':<12} {'RESULTADO'}")
    print(f"  {'-'*50}")

    for user, passwd, desc in credentials:
        try:
            conn = SMBConnection(ip, ip, timeout=8)
            conn.login(user, passwd)

            # Login OK - verifica o que consegue fazer
            print(f"  {G}{BOLD}[+] {desc:<30} LOGIN OK{W}")

            # Tenta listar shares
            try:
                shares = conn.listShares()
                nomes = [s['shi1_netname'][:-1] for s in shares]
                print(f"      {G}Shares visiveis: {nomes}{W}")
            except Exception as e:
                err = str(e)
                if "ACCESS_DENIED" in err or "0xc0000022" in err:
                    print(f"      {Y}Shares: acesso negado (login funciona, mas sem permissao de lista){W}")
                else:
                    print(f"      {Y}Shares: {err[:80]}{W}")

            # Tenta ler info do servidor
            host   = conn.getServerName()   or "(vazio)"
            os_str = conn.getServerOS()     or "(vazio)"
            print(f"      {C}Host: {host} | OS: {os_str}{W}")

            conn.close()
            return True   # achou acesso, para aqui

        except Exception as e:
            err = str(e)
            if "STATUS_LOGON_FAILURE" in err:
                status = "credencial invalida"
            elif "STATUS_ACCESS_DENIED" in err:
                status = "acesso negado"
            elif "STATUS_ACCOUNT_DISABLED" in err:
                status = f"{Y}conta desabilitada{W}"
            elif "STATUS_ACCOUNT_LOCKED_OUT" in err:
                status = f"{R}conta bloqueada{W}"
            elif "timed out" in err.lower():
                status = f"{Y}timeout{W}"
            else:
                status = err[:60]
            print(f"  {R}[-] {desc:<30}{W} {status}")

    print(f"\n  {R}Nenhum acesso anonimo disponivel.{W}")
    return False

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Uso: python3 test_anon.py <IP>")
        sys.exit(1)
    test_anon(sys.argv[1])
