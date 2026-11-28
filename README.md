# 🛡️ CyberSec & Forensics Lab

Laboratório prático de ferramentas em **Python** voltadas para **Segurança da Informação**, **Perícia Forense Digital** e **Análise de Redes**, desenvolvido utilizando exclusivamente bibliotecas nativas (`hashlib`, `socket`, `concurrent.futures`, `json`).

## ⚙️ Ferramentas Disponíveis (`sec_audit_toolkit.py`)
1. **Gerador & Auditor de Integridade (SHA-256):** Mapeia recursivamente diretórios, registra *hashes* criptográficos em baseline JSON com *timestamp* e detecta alterações, exclusões ou inserções não autorizadas de arquivos.
2. **Scanner de Portas & Banner Grabbing:** Realiza varredura concorrente (*multithreading*) das principais portas TCP de serviços críticos (SSH, SMB, RDP, MySQL, HTTP/HTTPS) e captura *banners* de resposta para análise de superfície de ataque.

## 🚀 Como Executar
1. Clone o repositório:
   
   git clone [https://github.com/brunogladjorge-lang/CyberSec-Forensics-Lab.git](https://github.com/brunogladjorge-lang/CyberSec-Forensics-Lab.git)