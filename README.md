# Criptografia com DES — Atividade Prática

Programa em Python que criptografa e decriptografa texto e arquivos usando o algoritmo **DES**, com chave digitada pelo usuário e menu no console.

---

## 1. Como executar

```bash
pip install pycryptodome
python des_cripto.py
```

Testado em Python 3.8+. Funciona no Windows, Linux e macOS.

---

## 2. O que o programa faz

| Opção | Fonte dos dados | Saída |
|---|---|---|
| 1 | Texto fixo, escrito na constante `TEXTO_FIXO` | Mostra cifrado (hex + base64) e decifrado no console |
| 2 | Texto digitado no console | Mostra cifrado (hex + base64) e decifrado no console |
| 3 | Arquivo `.txt` lido do disco | Grava `arquivo.txt.des` / recupera `arquivo.recuperado.txt` |
| 4 | Arquivo binário (foto, pdf, mp3…) | Grava `arquivo.png.des` / recupera `arquivo.recuperado.png` |
| 0 | — | Sai |

---

## 3. Como o DES é aplicado aqui

### 3.1 Bloco e chave

O DES é uma **cifra de bloco**: ele opera sobre blocos de **64 bits (8 bytes)** por vez, com uma chave de 64 bits — dos quais 8 são bits de paridade, resultando em **56 bits efetivos** de chave.

Internamente o DES executa:

1. **Permutação inicial (IP)** dos 64 bits de entrada;
2. **16 rodadas de Feistel**: o bloco é dividido em metades L e R; a cada rodada, R passa pela função `f` (expansão E → XOR com a subchave → 8 S-boxes → permutação P) e o resultado sofre XOR com L;
3. **Permutação inicial inversa (IP⁻¹)**.

As 16 subchaves de 48 bits saem do escalonamento de chaves (PC-1, deslocamentos circulares, PC-2).

Neste trabalho essas etapas são executadas pela biblioteca `pycryptodome`, que implementa o DES padrão (FIPS 46-3).

### 3.2 Derivação da chave

A atividade pede chave digitada, mas o DES exige exatamente 8 bytes. Se o usuário digitasse uma senha de tamanho qualquer, o programa quebraria.

Solução: a senha passa por **SHA-256** e os **8 primeiros bytes** do resumo viram a chave DES.

```python
resumo = hashlib.sha256(senha.encode("utf-8")).digest()
chave  = resumo[:8]
```

Vantagens: aceita senha de qualquer tamanho, distribui melhor os bits (uma senha como `"12345678"` tem bits muito enviesados) e é determinística — a mesma senha sempre gera a mesma chave, o que é essencial para decriptografar depois.

### 3.3 Modo de operação: CBC

Como a mensagem quase sempre é maior que 8 bytes, é preciso um **modo de operação** que encadeie os blocos.

- No modo **ECB**, blocos iguais de texto claro geram blocos cifrados iguais — o padrão do arquivo original continua visível (é o famoso "pinguim ECB").
- No modo **CBC**, cada bloco de texto claro sofre XOR com o bloco cifrado anterior antes de entrar no DES. O primeiro bloco usa um **vetor de inicialização (IV)** aleatório de 8 bytes.

```
C₁ = DES(P₁ ⊕ IV)
Cᵢ = DES(Pᵢ ⊕ Cᵢ₋₁)
```

O IV não é secreto, mas precisa ser conhecido na decriptografia — por isso o programa o grava nos **8 primeiros bytes** do arquivo cifrado.

Efeito colateral útil: criptografar o mesmo arquivo duas vezes com a mesma chave produz saídas diferentes, porque o IV muda.

### 3.4 Padding PKCS#7

O DES só cifra blocos completos de 8 bytes. Se faltam N bytes para fechar o bloco, o programa acrescenta **N bytes com o valor N**:

```
"ABC"  (3 bytes) →  41 42 43 05 05 05 05 05
```

Se a mensagem já é múltipla de 8, adiciona-se um bloco inteiro `08 08 08 08 08 08 08 08` — assim a remoção nunca fica ambígua.

Isso também dá uma **verificação implícita de chave**: com a chave errada, o último byte decifrado dificilmente forma um padding válido, e o programa avisa em vez de gravar lixo.

---

## 4. Estrutura do arquivo cifrado

```
┌────────────┬──────────────────────────────────────────┐
│  IV        │  criptograma (múltiplo de 8 bytes)       │
│  8 bytes   │  DES-CBC(dados + padding PKCS#7)         │
└────────────┴──────────────────────────────────────────┘
```

Por isso um arquivo cifrado é sempre maior que o original: **8 bytes de IV + 1 a 8 bytes de padding**.

---

## 5. Por que Python

- **Legibilidade**: o código fica próximo do pseudocódigo da aula, o que ajuda na apresentação.
- **`pycryptodome`**: implementação madura e correta do DES; não é preciso reescrever S-boxes e permutações e arriscar erros sutis.
- **Arquivos binários são triviais**: `open(caminho, "rb")` devolve `bytes` e o mesmo código serve para .txt, .png e .pdf — sem diferença entre texto e binário, ao contrário do que ocorre em linguagens onde string e byte array são tipos distintos.
- **Multiplataforma** e já usado na disciplina (o exemplo de esteganografia LSB é em Python).

Java também seria uma escolha razoável (`javax.crypto.Cipher.getInstance("DES/CBC/PKCS5Padding")`), com o mesmo desenho; o código só fica mais verboso.

---

## 6. Roteiro de teste (para o print da entrega)

```
1. Rode o programa, escolha [2], digite uma frase e a chave.
   → observe o hex/base64 do criptograma e o texto recuperado idêntico.

2. Crie um teste.txt, escolha [3] → [1], chave "senha123".
   → gera teste.txt.des (abra no bloco de notas: é ilegível).

3. Escolha [3] → [2] com a chave CERTA  → gera teste.recuperado.txt igual ao original.
4. Repita com a chave ERRADA           → o programa acusa "padding inválido".

5. Escolha [4] → [1] com uma foto .png → gera foto.png.des (não abre mais no visualizador).
6. Escolha [4] → [2] com a chave certa → gera foto.recuperado.png, idêntica à original.
```

---

## 7. Observação de segurança

O DES tem chave de **56 bits efetivos** e é considerado **quebrado desde 1998** por busca exaustiva — a máquina Deep Crack, da EFF, encontrou a chave em cerca de 56 horas, e hoje isso é questão de horas com hardware comum. Seu uso aqui é **didático**.

Em produção, usa-se **AES-128/256** em modo autenticado (GCM), com a chave derivada da senha por uma função lenta (PBKDF2, scrypt ou Argon2) e um salt aleatório — e não por um SHA-256 simples como neste exercício.
