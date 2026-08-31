"""
=============================================================================
 SEGURANCA COMPUTACIONAL - ATIVIDADE PRATICA
 Criptografia e decriptografia com o algoritmo DES
=============================================================================

 O programa permite criptografar/decriptografar:
   1) um texto fixo, escrito diretamente no codigo
   2) um texto digitado no console
   3) um texto lido de um arquivo .txt do disco
   4) um arquivo binario qualquer (foto, pdf, mp3, ...)

 A chave criptografica e digitada pelo usuario.

 Dependencia:  pip install pycryptodome
=============================================================================
"""

import os
import hashlib
import base64

from Crypto.Cipher import DES
from Crypto.Random import get_random_bytes


# ---------------------------------------------------------------------------
# CONSTANTES DO DES
# ---------------------------------------------------------------------------

# O DES trabalha com blocos de 64 bits (8 bytes)
TAMANHO_BLOCO = 8

# A chave do DES tambem tem 64 bits (8 bytes), mas 8 desses bits sao de
# paridade. Ou seja, a chave efetiva tem 56 bits.
TAMANHO_CHAVE = 8

# Texto fixo usado na opcao 1 do menu
TEXTO_FIXO = "A criptografia protege a informacao em transito e em repouso."


# ---------------------------------------------------------------------------
# DERIVACAO DA CHAVE
# ---------------------------------------------------------------------------

def derivar_chave(senha):
    """
    Transforma a senha digitada (de qualquer tamanho) em uma chave
    de exatamente 8 bytes, que e o tamanho exigido pelo DES.

    Usamos SHA-256 e aproveitamos os 8 primeiros bytes do resumo.
    Isso evita que o usuario precise digitar exatamente 8 caracteres
    e distribui melhor os bits da chave.
    """
    resumo = hashlib.sha256(senha.encode("utf-8")).digest()
    return resumo[:TAMANHO_CHAVE]


def pedir_chave():
    """Solicita a chave ao usuario e devolve a chave derivada de 8 bytes."""
    while True:
        senha = input("Digite a chave criptografica: ").strip()

        if senha:
            chave = derivar_chave(senha)
            print(f"Chave DES gerada (hex): {chave.hex()}")
            return chave

        print("A chave nao pode ser vazia.")


# ---------------------------------------------------------------------------
# PREENCHIMENTO (PADDING) PKCS#7
# ---------------------------------------------------------------------------

def aplicar_padding(dados):
    """
    O DES so cifra blocos completos de 8 bytes.
    Se a mensagem nao for multipla de 8, completamos o ultimo bloco.

    No PKCS#7, se faltam N bytes, acrescentamos N bytes com o valor N.
    Quando a mensagem ja e multipla de 8, adicionamos um bloco inteiro
    de 8 bytes com valor 8 - assim a remocao nunca fica ambigua.
    """
    faltam = TAMANHO_BLOCO - (len(dados) % TAMANHO_BLOCO)
    return dados + bytes([faltam] * faltam)


def remover_padding(dados):
    """Remove o preenchimento PKCS#7 depois de decifrar."""
    if not dados or len(dados) % TAMANHO_BLOCO != 0:
        raise ValueError("Dados invalidos: tamanho nao e multiplo de 8.")

    quantidade = dados[-1]

    if quantidade < 1 or quantidade > TAMANHO_BLOCO:
        raise ValueError("Padding invalido - a chave provavelmente esta errada.")

    if dados[-quantidade:] != bytes([quantidade] * quantidade):
        raise ValueError("Padding invalido - a chave provavelmente esta errada.")

    return dados[:-quantidade]


# ---------------------------------------------------------------------------
# NUCLEO: CIFRAR E DECIFRAR COM DES EM MODO CBC
# ---------------------------------------------------------------------------

def cifrar(dados, chave):
    """
    Cifra uma sequencia de bytes com DES no modo CBC.

    Modo CBC (Cipher Block Chaining):
      - cada bloco de texto claro sofre XOR com o bloco cifrado anterior
        antes de entrar no DES;
      - o primeiro bloco usa um vetor de inicializacao (IV) aleatorio.

    Isso faz com que blocos iguais gerem saidas diferentes, o que nao
    acontece no modo ECB.

    O IV nao e secreto, mas precisa ser conhecido na decriptografia.
    Por isso ele e gravado nos 8 primeiros bytes da saida.
    """
    iv = get_random_bytes(TAMANHO_BLOCO)

    cifrador = DES.new(chave, DES.MODE_CBC, iv)

    dados_com_padding = aplicar_padding(dados)

    return iv + cifrador.encrypt(dados_com_padding)


def decifrar(dados, chave):
    """
    Decifra bytes produzidos pela funcao cifrar().
    Os 8 primeiros bytes da entrada sao o IV.
    """
    if len(dados) < TAMANHO_BLOCO * 2:
        raise ValueError("Dados cifrados muito curtos ou corrompidos.")

    iv = dados[:TAMANHO_BLOCO]
    corpo = dados[TAMANHO_BLOCO:]

    decifrador = DES.new(chave, DES.MODE_CBC, iv)

    return remover_padding(decifrador.decrypt(corpo))


# ---------------------------------------------------------------------------
# FUNCOES AUXILIARES DE EXIBICAO
# ---------------------------------------------------------------------------

def titulo(texto):
    print("\n" + "=" * 65)
    print(texto)
    print("=" * 65)


def mostrar_bytes(rotulo, dados, limite=48):
    """Mostra bytes em hexadecimal, truncando quando forem muitos."""
    trecho = dados[:limite]
    sufixo = "..." if len(dados) > limite else ""
    print(f"{rotulo} ({len(dados)} bytes)")
    print(f"  hex: {trecho.hex()}{sufixo}")


def demonstrar_texto(texto, chave):
    """
    Cifra e decifra um texto, mostrando cada etapa.
    Usada pelas opcoes 1 e 2 do menu.
    """
    dados = texto.encode("utf-8")

    print("\n--- TEXTO CLARO ---")
    print(texto)
    mostrar_bytes("Bytes originais", dados)

    cifrado = cifrar(dados, chave)

    print("\n--- TEXTO CIFRADO ---")
    mostrar_bytes("Bytes cifrados (IV + criptograma)", cifrado)
    print(f"  base64: {base64.b64encode(cifrado).decode()}")

    recuperado = decifrar(cifrado, chave)

    print("\n--- TEXTO DECIFRADO ---")
    print(recuperado.decode("utf-8"))

    print("\nConferencia:", "OK - identico ao original"
          if recuperado == dados else "FALHOU")


# ---------------------------------------------------------------------------
# OPCAO 1 - TEXTO FIXO NO CODIGO
# ---------------------------------------------------------------------------

def opcao_texto_fixo():
    titulo("OPCAO 1 - TEXTO FIXO NO CODIGO")

    print("\nTexto definido na constante TEXTO_FIXO do programa.")

    chave = pedir_chave()

    demonstrar_texto(TEXTO_FIXO, chave)


# ---------------------------------------------------------------------------
# OPCAO 2 - TEXTO DIGITADO NO CONSOLE
# ---------------------------------------------------------------------------

def opcao_texto_console():
    titulo("OPCAO 2 - TEXTO DIGITADO NO CONSOLE")

    texto = input("\nDigite o texto que sera criptografado:\n> ")

    if not texto:
        print("Nenhum texto informado.")
        return

    chave = pedir_chave()

    demonstrar_texto(texto, chave)


# ---------------------------------------------------------------------------
# OPCAO 3 - ARQUIVO DE TEXTO (.txt)
# ---------------------------------------------------------------------------

def opcao_arquivo_texto():
    titulo("OPCAO 3 - ARQUIVO DE TEXTO (.txt)")

    print("\n[1] Criptografar um arquivo .txt")
    print("[2] Decriptografar um arquivo .txt.des")

    acao = input("\nEscolha: ").strip()

    if acao == "1":

        caminho = input("Caminho do arquivo .txt: ").strip().strip('"')

        if not os.path.isfile(caminho):
            print("Erro: arquivo nao encontrado.")
            return

        # newline="" impede que o Python traduza as quebras de linha.
        # Sem isso, no Windows, o arquivo recuperado nao ficaria byte a
        # byte identico ao original (LF viraria CRLF na regravacao).
        with open(caminho, "r", encoding="utf-8", newline="") as arquivo:
            texto = arquivo.read()

        print(f"\nConteudo lido ({len(texto)} caracteres):")
        print("-" * 65)
        print(texto[:300] + ("..." if len(texto) > 300 else ""))
        print("-" * 65)

        chave = pedir_chave()

        cifrado = cifrar(texto.encode("utf-8"), chave)

        saida = caminho + ".des"

        # A saida e binaria, por isso gravamos em modo "wb"
        with open(saida, "wb") as arquivo:
            arquivo.write(cifrado)

        mostrar_bytes("\nCriptograma", cifrado)
        print(f"\nArquivo criptografado gravado em: {saida}")

    elif acao == "2":

        caminho = input("Caminho do arquivo .txt.des: ").strip().strip('"')

        if not os.path.isfile(caminho):
            print("Erro: arquivo nao encontrado.")
            return

        with open(caminho, "rb") as arquivo:
            cifrado = arquivo.read()

        chave = pedir_chave()

        try:
            dados = decifrar(cifrado, chave)
            texto = dados.decode("utf-8")
        except Exception as erro:
            print(f"\nErro ao decriptografar: {erro}")
            return

        print(f"\nTexto recuperado ({len(texto)} caracteres):")
        print("-" * 65)
        print(texto[:300] + ("..." if len(texto) > 300 else ""))
        print("-" * 65)

        # Remove o sufixo .des e insere ".recuperado" antes da extensao,
        # do mesmo modo que a opcao 4 (ex.: teste.txt.des -> teste.recuperado.txt)
        base = caminho[:-4] if caminho.endswith(".des") else caminho
        raiz, extensao = os.path.splitext(base)
        saida = f"{raiz}.recuperado{extensao}"

        with open(saida, "w", encoding="utf-8", newline="") as arquivo:
            arquivo.write(texto)

        print(f"\nArquivo recuperado gravado em: {saida}")

    else:
        print("Opcao invalida.")


# ---------------------------------------------------------------------------
# OPCAO 4 - ARQUIVO BINARIO (foto, pdf, ...)
# ---------------------------------------------------------------------------

def opcao_arquivo_binario():
    titulo("OPCAO 4 - ARQUIVO BINARIO (foto, pdf, ...)")

    print("\n[1] Criptografar um arquivo binario")
    print("[2] Decriptografar um arquivo .des")

    acao = input("\nEscolha: ").strip()

    if acao == "1":

        caminho = input("Caminho do arquivo: ").strip().strip('"')

        if not os.path.isfile(caminho):
            print("Erro: arquivo nao encontrado.")
            return

        # Leitura em modo binario - vale para qualquer tipo de arquivo
        with open(caminho, "rb") as arquivo:
            dados = arquivo.read()

        print(f"\nArquivo lido: {len(dados):,} bytes")
        mostrar_bytes("Inicio do arquivo original", dados, limite=32)

        chave = pedir_chave()

        cifrado = cifrar(dados, chave)

        saida = caminho + ".des"

        with open(saida, "wb") as arquivo:
            arquivo.write(cifrado)

        mostrar_bytes("\nInicio do criptograma", cifrado, limite=32)
        print(f"\nArquivo criptografado gravado em: {saida}")
        print("Observe que o arquivo cifrado nao abre mais no visualizador.")

    elif acao == "2":

        caminho = input("Caminho do arquivo .des: ").strip().strip('"')

        if not os.path.isfile(caminho):
            print("Erro: arquivo nao encontrado.")
            return

        with open(caminho, "rb") as arquivo:
            cifrado = arquivo.read()

        chave = pedir_chave()

        try:
            dados = decifrar(cifrado, chave)
        except Exception as erro:
            print(f"\nErro ao decriptografar: {erro}")
            return

        # Remove o sufixo .des e marca o arquivo como recuperado,
        # preservando a extensao original (ex.: foto.recuperado.png)
        base = caminho[:-4] if caminho.endswith(".des") else caminho
        raiz, extensao = os.path.splitext(base)
        saida = f"{raiz}.recuperado{extensao}"

        with open(saida, "wb") as arquivo:
            arquivo.write(dados)

        mostrar_bytes("\nInicio do arquivo recuperado", dados, limite=32)
        print(f"\nArquivo recuperado gravado em: {saida}")
        print("Ele deve abrir normalmente, identico ao original.")

    else:
        print("Opcao invalida.")


# ---------------------------------------------------------------------------
# MENU PRINCIPAL
# ---------------------------------------------------------------------------

def menu():
    while True:

        titulo("CRIPTOGRAFIA COM DES - SEGURANCA COMPUTACIONAL")

        print("""
[1] Texto fixo no codigo
[2] Texto digitado no console
[3] Arquivo de texto (.txt) do disco
[4] Arquivo binario (foto, pdf, ...)
[0] Sair
""")

        escolha = input("Escolha uma opcao: ").strip()

        if escolha == "1":
            opcao_texto_fixo()

        elif escolha == "2":
            opcao_texto_console()

        elif escolha == "3":
            opcao_arquivo_texto()

        elif escolha == "4":
            opcao_arquivo_binario()

        elif escolha == "0":
            print("\nEncerrando o programa.")
            break

        else:
            print("\nOpcao invalida.")

        input("\nPressione ENTER para voltar ao menu...")


if __name__ == "__main__":
    menu()
