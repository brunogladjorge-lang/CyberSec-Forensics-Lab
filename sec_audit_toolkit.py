import hashlib
import json
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

BASELINE_FILE = "integrity_baseline.json"

PORTAS_COMUNS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 135: "RPC",
    139: "NetBIOS", 443: "HTTPS", 445: "SMB",
    3306: "MySQL/MariaDB", 3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-Alt"
}

# ==========================================
# MÓDULO 1: INTEGRIDADE FORENSE (SHA-256)
# ==========================================
def calcular_sha256(caminho_arquivo: str) -> str:
    sha256 = hashlib.sha256()
    with open(caminho_arquivo, "rb") as f:
        for bloco in iter(lambda: f.read(4096), b""):
            sha256.update(bloco)
    return sha256.hexdigest()

def mapear_diretorio(diretorio: str) -> dict:
    hashes = {}
    for raiz, _, arquivos in os.walk(diretorio):
        for nome in arquivos:
            if nome == BASELINE_FILE:
                continue
            caminho_completo = os.path.join(raiz, nome)
            caminho_relativo = os.path.relpath(caminho_completo, diretorio)
            hashes[caminho_relativo] = calcular_sha256(caminho_completo)
    return hashes

def gerar_baseline(diretorio: str):
    dados = {
        "timestamp": datetime.now().isoformat(),
        "diretorio": os.path.abspath(diretorio),
        "arquivos": mapear_diretorio(diretorio)
    }
    with open(BASELINE_FILE, "w", encoding="utf-8") as f:
        json.dump(dados, f, indent=4)
    print(f"[+] Baseline gerado com {len(dados['arquivos'])} arquivos em '{BASELINE_FILE}'.")

def auditar_integridade(diretorio: str):
    if not os.path.exists(BASELINE_FILE):
        print("[-] Baseline não encontrado. Gere o baseline primeiro.")
        return

    with open(BASELINE_FILE, "r", encoding="utf-8") as f:
        baseline = json.load(f)["arquivos"]

    atual = mapear_diretorio(diretorio)

    alterados = [arq for arq in baseline if arq in atual and baseline[arq] != atual[arq]]
    removidos = [arq for arq in baseline if arq not in atual]
    novos = [arq for arq in atual if arq not in baseline]

    print("\n=== RELATÓRIO DE AUDITORIA DE INTEGRIDADE ===")
    print(f"Arquivos íntegros : {len(atual) - len(alterados) - len(novos)}")
    print(f"Arquivos alterados: {len(alterados)} -> {alterados}")
    print(f"Arquivos removidos: {len(removidos)} -> {removidos}")
    print(f"Arquivos novos    : {len(novos)} -> {novos}")

# ==========================================
# MÓDULO 2: SCANNER DE PORTAS & BANNER
# ==========================================
def testar_porta(alvo: str, porta: int):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.8)
            if s.connect_ex((alvo, porta)) == 0:
                servico = PORTAS_COMUNS.get(porta, "Desconhecido")
                banner = ""
                try:
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = s.recv(64).decode(errors="ignore").splitlines()[0]
                except Exception:
                    pass
                print(f"[ABERTA] Porta {porta:<5} | Serviço: {servico:<14} | Banner: {banner}")
    except Exception:
        pass

def executar_scanner(host: str):
    print(f"\n[*] Escaneando portas comuns em {host}...\n")
    with ThreadPoolExecutor(max_workers=20) as executor:
        for porta in PORTAS_COMUNS:
            executor.submit(testar_porta, host, porta)
    print("\n[+] Varredura de rede concluída.")

# ==========================================
# MENU PRINCIPAL
# ==========================================
if __name__ == "__main__":
    while True:
        print("\n==========================================")
        print("   SEC-AUDIT TOOLKIT (FORENSE & REDES)    ")
        print("==========================================")
        print("1 - Gerar Baseline SHA-256 de Diretório")
        print("2 - Auditar Integridade de Diretório")
        print("3 - Scanner de Portas TCP & Banner Grabbing")
        print("0 - Sair")
        
        escolha = input("\nSelecione uma opção: ").strip()

        if escolha == "1":
            alvo = input("Diretório alvo (Enter para pasta atual): ").strip() or "."
            gerar_baseline(alvo)
        elif escolha == "2":
            alvo = input("Diretório alvo (Enter para pasta atual): ").strip() or "."
            auditar_integridade(alvo)
        elif escolha == "3":
            host = input("Host autorizado (ex: 127.0.0.1): ").strip() or "127.0.0.1"
            executar_scanner(host)
        elif escolha == "0":
            break
        else:
            print("[-] Opção inválida.")