# File Encryption & Decryption Tool (x86 MASM + Irvine32)

A menu-driven 32-bit console utility written in **x86 Assembly Language (MASM)** using the **Irvine32** library. Built as a semester project for **Computer Organization and Assembly Language (COAL)** at the Department of Cyber Security, Air University, Multan.

This tool reads plain text or files into memory, encrypts them using either a multi-byte repeating XOR cipher or a custom **Rolling-Key (ROL/ROR + Position)** mode, saves the output to disk, and verifies decryption byte-by-byte against the original file.

---

## Features

- **Dual Encryption Modes:**
  - **Normal Mode (Multi-Byte XOR):** Repeats a 1–16 character user-defined key across the data.
  - **Rolling-Key / ROL Mode:** Dynamically rotates the key byte (`ROL` on even indices, `ROR` on odd indices) and adds the byte position before XORing, hiding repeated plaintext patterns.
- **Direct Text & File Support:** Type text directly (auto-saved as original + encrypted files) or encrypt/decrypt existing `.txt` files.
- **Byte-by-Byte Verification:** Decrypts with a given key/mode and compares the result against the original file, reporting either a match or the exact number of differing bytes.
- **Wrong-Key / Wrong-Mode Demo:** Clearly demonstrates decryption failure with a garbage preview and mismatch count.
- **Built-in Hex Viewer:** Displays the first 64 bytes of any file in clean 16-bytes-per-line hexadecimal format.
- **Mode Comparison Table:** Uses a 256-entry frequency table to compare Normal vs. ROL mode on Unique Bytes, Max Repeat Count, and the first 16 cipher bytes.
- **Safe Error Handling:** Gracefully handles missing files, empty files, empty keys/names, invalid menu choices, invalid modes, and files exceeding the 5,000-byte buffer limit.

---

## How the Encryption Works

### 1. Normal Mode (Multi-Byte XOR)
Each byte of plaintext is XORed with the corresponding byte of the repeating key:

`C[i] = P[i] XOR K[i mod L]`

Where `L` is the length of the key (1 to 16 characters).

### 2. Rolling-Key Mode (ROL / ROR)
To reduce visible patterns in repeating characters, the key byte `kb = K[i mod L]` is modified at every position `i` (all operations are 8-bit):

- If `i` is **even**: `ROL kb, (i AND 7)`
- If `i` is **odd**: `ROR kb, (i AND 7)`
- Add position offset: `k(i) = kb + i`
- Encrypt/Decrypt: `C[i] = P[i] XOR k(i)`

Because XOR is its own inverse (`(P XOR k) XOR k = P`) and only the key byte is rotated (never the data), running the same loop with the same key and mode restores the original plaintext.

### Worked Example (`Text: Rafay`, `Key: APPLE`)

| Index (`i`) | Plain Char | Hex | Normal Cipher (Hex) | ROL Cipher (Hex) |
| :---: | :---: | :---: | :---: | :---: |
| 0 | `R` | `52` | `13` | `13` |
| 1 | `a` | `61` | `31` | `48` |
| 2 | `f` | `66` | `36` | `25` |
| 3 | `a` | `61` | `2D` | `ED` |
| 4 | `y` | `79` | `3C` | `21` |

---

## Menu Options

| Option | Function | Description |
| :---: | :--- | :--- |
| **1** | Normal Encryption (Text) | Type text, save original, encrypt in Normal mode |
| **2** | ROL Encryption (Text) | Type text, save original, encrypt in ROL mode |
| **3** | Encrypt File | Encrypt an existing file (choose Normal or ROL mode) |
| **4** | Decrypt File | Decrypt, preview text, and compare byte-by-byte with original |
| **5** | View Hex | Display first 64 bytes of a file in hexadecimal |
| **6** | Compare | Compare Normal vs. ROL mode using a 256-entry frequency table |
| **7** | Exit | Exit the program |

---

## Build & Run (Visual Studio + Irvine32)

1. Open a 32-bit MASM project in **Microsoft Visual Studio** configured with the **Irvine32** library.
2. Add `Encryption Code.asm` to the project and build (`x86` / Debug).
3. Run the console executable and follow the menu prompts (options `1–7`).

---

## Repository Contents

- `Encryption Code.asm` — Complete x86 MASM source code (~750 lines, 9 modules)
- `COAL_Project_Report.docx` — Full project report with flowcharts, test cases, and screenshots
- `COAL_Project_Presentation.pptx` — 8-slide project presentation deck
- `Abdul_Rafay_COAL_Proposal.docx` — Initial project proposal

---

> **Disclaimer:** Both XOR and Rolling-Key modes are educational ciphers designed to demonstrate low-level bitwise operations, memory buffers, and file handling in assembly language. They are not intended as a replacement for modern cryptographic standards such as AES.
