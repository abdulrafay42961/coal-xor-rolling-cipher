; ==========================================================================
;  File Encryption and Decryption Tool  (x86 MASM + Irvine32)
;  Author : Abdul Rafay (2510034)
; ==========================================================================
INCLUDE Irvine32.inc
BUF_SIZE = 5000
NAME_MAX = 100
KEY_MAX  = 16
; ==========================================================================
;  MODULE 1 : DATA AND MESSAGES
; ==========================================================================
.data
msgBanner   BYTE "=== File Encryption Tool (XOR) ===",0Dh,0Ah,0
msgMenu     BYTE 0Dh,0Ah
            BYTE "1. Normal Encryption (Text)",0Dh,0Ah
            BYTE "2. ROL Encryption (Text)",0Dh,0Ah
            BYTE "3. Encrypt File",0Dh,0Ah
            BYTE "4. Decrypt File",0Dh,0Ah
            BYTE "5. View Hex",0Dh,0Ah
            BYTE "6. Compare",0Dh,0Ah
            BYTE "7. Exit",0Dh,0Ah
            BYTE "Choice: ",0
; short prompts
msgTxt      BYTE "Enter text: ",0
msgOrigSave BYTE "Save original file as: ",0
msgEncSave  BYTE "Save encrypted file as: ",0
msgInName   BYTE "Input file: ",0
msgOutName  BYTE "Output file: ",0
msgEncName  BYTE "Encrypted file: ",0
msgDecName  BYTE "Save decrypted file as: ",0
msgOrigName BYTE "Original file: ",0
msgKey      BYTE "Key (1-16 chars): ",0
msgMode     BYTE "Mode (1=Normal, 2=ROL): ",0
; errors
errOpen     BYTE "Error: Cannot open file.",0Dh,0Ah,0
errRead     BYTE "Error: Cannot read file.",0Dh,0Ah,0
errCreate   BYTE "Error: Cannot create file.",0Dh,0Ah,0
errEmptyF   BYTE "Error: File is empty.",0Dh,0Ah,0
errEmptyTxt BYTE "Text cannot be empty.",0Dh,0Ah,0
errEmptyName BYTE "Name cannot be empty.",0Dh,0Ah,0
errEmptyKey BYTE "Key cannot be empty.",0Dh,0Ah,0
errBadMode  BYTE "Enter 1 or 2.",0Dh,0Ah,0
errBadChoice BYTE "Enter 1 to 7.",0Dh,0Ah,0
msgBig      BYTE "Warning: Only first 5000 bytes used.",0Dh,0Ah,0
; status
msgSavedOrig BYTE "Original file saved.",0Dh,0Ah,0
msgDoneEnc   BYTE "Encrypted file saved.",0Dh,0Ah,0
msgDoneDec   BYTE "Decrypted file saved.",0Dh,0Ah,0
msgFirstHex  BYTE "Encrypted hex (first 64):",0Dh,0Ah,0
msgHexTitle  BYTE "Hex view (first 64):",0Dh,0Ah,0
msgPreview   BYTE "Decrypted preview:",0Dh,0Ah,0
msgMatch     BYTE "Success: Files match (Correct Key).",0Dh,0Ah,0
msgMismatch  BYTE "Wrong Key / Mismatch: ",0
msgDiffTail  BYTE " byte(s) differ.",0Dh,0Ah,0
msgLenDiff   BYTE "Mismatch: File lengths differ.",0Dh,0Ah,0
msgCmpHead   BYTE 0Dh,0Ah,"Mode",09h,"Unique",09h,"Max Repeat",09h,"First 16 bytes (hex)",0Dh,0Ah,0
lblNormal    BYTE "Normal",09h,0
lblRolling   BYTE "ROL   ",09h,0

; names and key
inName      BYTE NAME_MAX+1 DUP(0)
outName     BYTE NAME_MAX+1 DUP(0)
origName    BYTE NAME_MAX+1 DUP(0)
key         BYTE KEY_MAX+1 DUP(0)
keyLen      DWORD 0

; buffers
origBuf     BYTE BUF_SIZE DUP(0)
encBuf      BYTE BUF_SIZE DUP(0)
decBuf      BYTE BUF_SIZE DUP(0)
freqTable   DWORD 256 DUP(0)

; working variables
fileHandle  DWORD ?
bytesRead   DWORD ?
wBuf        DWORD ?
wLen        DWORD ?
fileLen     DWORD 0
curMode     DWORD 1
rollCount   DWORD 0
namePrompt  DWORD ?
uniqueCnt   DWORD 0
maxCnt      DWORD 0

.code
; ==========================================================================
;  MODULE 2 : INPUT
; ==========================================================================
GetString PROC
    push ecx
    call WriteString
    pop  ecx
    mov  edx, edi
    call ReadString
    ret
GetString ENDP

AskName PROC
    mov  namePrompt, edx
anRetry:
    mov  edx, namePrompt
    mov  ecx, NAME_MAX
    call GetString
    cmp  eax, 0
    jne  anOk
    mov  edx, OFFSET errEmptyName
    call WriteString
    jmp  anRetry
anOk:
    ret
AskName ENDP

AskKey PROC
akRetry:
    mov  edx, OFFSET msgKey
    mov  edi, OFFSET key
    mov  ecx, KEY_MAX
    call GetString
    cmp  eax, 0
    jne  akOk
    mov  edx, OFFSET errEmptyKey
    call WriteString
    jmp  akRetry
akOk:
    mov  keyLen, eax
    ret
AskKey ENDP

AskMode PROC
amRetry:
    mov  edx, OFFSET msgMode
    call WriteString
    call ReadDec
    cmp  eax, 1
    je   amOk
    cmp  eax, 2
    je   amOk
    mov  edx, OFFSET errBadMode
    call WriteString
    jmp  amRetry
amOk:
    ret
AskMode ENDP

; ==========================================================================
;  MODULE 3 : FILE HANDLING
; ==========================================================================

ReadFileToBuffer PROC
    call OpenInputFile
    cmp  eax, INVALID_HANDLE_VALUE
    je   rfOpenFail
    mov  fileHandle, eax
    mov  edx, edi
    mov  ecx, BUF_SIZE
    call ReadFromFile
    jc   rfReadFail
    mov  bytesRead, eax
    mov  eax, fileHandle
    call CloseFile
    mov  eax, bytesRead
    cmp  eax, BUF_SIZE
    jb   rfOk
    mov  edx, OFFSET msgBig
    call WriteString
    mov  eax, bytesRead
rfOk:
    clc
    ret
rfOpenFail:
    mov  edx, OFFSET errOpen
    call WriteString
    stc
    ret
rfReadFail:
    mov  eax, fileHandle
    call CloseFile
    mov  edx, OFFSET errRead
    call WriteString
    stc
    ret
ReadFileToBuffer ENDP

WriteBufferToFile PROC
    mov  wBuf, esi
    mov  wLen, ecx
    call CreateOutputFile
    cmp  eax, INVALID_HANDLE_VALUE
    je   wfFail
    mov  fileHandle, eax
    mov  edx, wBuf
    mov  ecx, wLen
    call WriteToFile
    mov  eax, fileHandle
    call CloseFile
    clc
    ret
wfFail:
    mov  edx, OFFSET errCreate
    call WriteString
    stc
    ret
WriteBufferToFile ENDP

; ==========================================================================
;  MODULE 4 : CRYPTO
; ==========================================================================

CryptNormal PROC
    pushad
    test ecx, ecx
    jz   cnEnd
    xor  ebx, ebx
cnLoop:
    mov  al, [esi]
    xor  al, key[ebx]
    mov  [edi], al
    inc  esi
    inc  edi
    inc  ebx
    cmp  ebx, keyLen
    jb   cnNoWrap
    xor  ebx, ebx
cnNoWrap:
    dec  ecx
    jnz  cnLoop
cnEnd:
    popad
    ret
CryptNormal ENDP

CryptRolling PROC
    pushad
    test ecx, ecx
    jz   crEnd
    mov  rollCount, ecx
    xor  ebx, ebx
    xor  edx, edx
crLoop:
    mov  al, key[ebx]
    mov  cl, dl
    and  cl, 7
    test dl, 1
    jnz  crOdd
    rol  al, cl
    jmp  crAdd
crOdd:
    ror  al, cl
crAdd:
    add  al, dl
    xor  al, [esi]
    mov  [edi], al
    inc  esi
    inc  edi
    inc  ebx
    cmp  ebx, keyLen
    jb   crNoWrap
    xor  ebx, ebx
crNoWrap:
    inc  edx
    cmp  edx, rollCount
    jb   crLoop
crEnd:
    popad
    ret
CryptRolling ENDP

RunCrypt PROC
    cmp  curMode, 1
    jne  rcRolling
    call CryptNormal
    ret
rcRolling:
    call CryptRolling
    ret
RunCrypt ENDP

; ==========================================================================
;  MODULE 5 : COMPARE
; ==========================================================================

CompareBuffers PROC
    push ecx
    push edx
    push esi
    push edi
    xor  eax, eax
    test ecx, ecx
    jz   cbEnd
cbLoop:
    mov  dl, [esi]
    cmp  dl, [edi]
    je   cbSame
    inc  eax
cbSame:
    inc  esi
    inc  edi
    dec  ecx
    jnz  cbLoop
cbEnd:
    pop  edi
    pop  esi
    pop  edx
    pop  ecx
    ret
CompareBuffers ENDP

ShowCompareResult PROC
    test eax, eax
    jnz  scBad
    mov  edx, OFFSET msgMatch
    call WriteString
    ret
scBad:
    push eax
    mov  edx, OFFSET msgMismatch
    call WriteString
    pop  eax
    call WriteDec
    mov  edx, OFFSET msgDiffTail
    call WriteString
    ret
ShowCompareResult ENDP

; ==========================================================================
;  MODULE 6 : DISPLAY
; ==========================================================================

ShowHexN PROC
    pushad
    test ecx, ecx
    jz   hxEnd
    xor  edx, edx
hxLoop:
    movzx eax, BYTE PTR [esi]
    mov  ebx, 1
    call WriteHexB
    mov  al, ' '
    call WriteChar
    inc  esi
    inc  edx
    test edx, 15
    jnz  hxNoNL
    call Crlf
hxNoNL:
    dec  ecx
    jnz  hxLoop
    test edx, 15
    jz   hxEnd
    call Crlf
hxEnd:
    popad
    ret
ShowHexN ENDP

ShowHex PROC
    cmp  ecx, 64
    jbe  shGo
    mov  ecx, 64
shGo:
    call ShowHexN
    ret
ShowHex ENDP

ShowText PROC
    pushad
    cmp  ecx, 64
    jbe  stGo
    mov  ecx, 64
stGo:
    test ecx, ecx
    jz   stEnd
stLoop:
    mov  al, [esi]
    cmp  al, 32
    jb   stDot
    cmp  al, 126
    ja   stDot
    jmp  stPrint
stDot:
    mov  al, '.'
stPrint:
    call WriteChar
    inc  esi
    dec  ecx
    jnz  stLoop
stEnd:
    call Crlf
    popad
    ret
ShowText ENDP

; ==========================================================================
;  MODULE 7 : ANALYSIS
; ==========================================================================

CountStats PROC
    pushad
    push edi
    push ecx
    mov  ecx, 256
    xor  eax, eax
    cld
    rep  stosd
    pop  ecx
    pop  edi
    test ecx, ecx
    jz   csScan
csCount:
    movzx eax, BYTE PTR [esi]
    inc  DWORD PTR [edi + eax*4]
    inc  esi
    dec  ecx
    jnz  csCount
csScan:
    mov  uniqueCnt, 0
    mov  maxCnt, 0
    mov  ecx, 256
    mov  esi, edi
csNext:
    mov  eax, [esi]
    cmp  eax, 0
    je   csSkip
    inc  uniqueCnt
    cmp  eax, maxCnt
    jbe  csSkip
    mov  maxCnt, eax
csSkip:
    add  esi, 4
    dec  ecx
    jnz  csNext
    popad
    ret
CountStats ENDP

PrintRow PROC
    pushad
    call WriteString
    mov  eax, uniqueCnt
    call WriteDec
    mov  al, 09h
    call WriteChar
    mov  eax, maxCnt
    call WriteDec
    mov  al, 09h
    call WriteChar
    mov  al, 09h
    call WriteChar
    cmp  ecx, 16
    jbe  prGo
    mov  ecx, 16
prGo:
    call ShowHexN
    popad
    ret
PrintRow ENDP

; ==========================================================================
;  MODULE 8 : ACTIONS
; ==========================================================================

; Option 1 & 2 : DoTextEncrypt (EAX = 1 Normal, 2 ROL)
DoTextEncrypt PROC
    mov  curMode, eax
teRetry:
    mov  edx, OFFSET msgTxt
    mov  edi, OFFSET origBuf
    mov  ecx, BUF_SIZE - 1
    call GetString
    cmp  eax, 0
    jne  teOk
    mov  edx, OFFSET errEmptyTxt
    call WriteString
    jmp  teRetry
teOk:
    mov  fileLen, eax

    mov  edx, OFFSET msgOrigSave
    mov  edi, OFFSET origName
    call AskName

    mov  edx, OFFSET msgEncSave
    mov  edi, OFFSET outName
    call AskName

    call AskKey

    ; Save original text file
    mov  edx, OFFSET origName
    mov  esi, OFFSET origBuf
    mov  ecx, fileLen
    call WriteBufferToFile
    jc   teDone
    mov  edx, OFFSET msgSavedOrig
    call WriteString

    ; Encrypt and save encrypted file
    mov  esi, OFFSET origBuf
    mov  edi, OFFSET encBuf
    mov  ecx, fileLen
    call RunCrypt

    mov  edx, OFFSET outName
    mov  esi, OFFSET encBuf
    mov  ecx, fileLen
    call WriteBufferToFile
    jc   teDone
    mov  edx, OFFSET msgDoneEnc
    call WriteString

    mov  edx, OFFSET msgFirstHex
    call WriteString
    mov  esi, OFFSET encBuf
    mov  ecx, fileLen
    call ShowHex
teDone:
    ret
DoTextEncrypt ENDP

; Option 3 : DoEncryptFile
DoEncryptFile PROC
    mov  edx, OFFSET msgInName
    mov  edi, OFFSET inName
    call AskName
    mov  edx, OFFSET msgOutName
    mov  edi, OFFSET outName
    call AskName
    call AskMode
    mov  curMode, eax
    call AskKey

    mov  edx, OFFSET inName
    mov  edi, OFFSET origBuf
    call ReadFileToBuffer
    jc   deDone
    cmp  eax, 0
    jne  deHasData
    mov  edx, OFFSET errEmptyF
    call WriteString
    jmp  deDone
deHasData:
    mov  fileLen, eax
    mov  esi, OFFSET origBuf
    mov  edi, OFFSET encBuf
    mov  ecx, fileLen
    call RunCrypt

    mov  edx, OFFSET outName
    mov  esi, OFFSET encBuf
    mov  ecx, fileLen
    call WriteBufferToFile
    jc   deDone

    mov  edx, OFFSET msgDoneEnc
    call WriteString
    mov  edx, OFFSET msgFirstHex
    call WriteString
    mov  esi, OFFSET encBuf
    mov  ecx, fileLen
    call ShowHex
deDone:
    ret
DoEncryptFile ENDP

; Option 4 : DoDecrypt (Works for both right & wrong key demo)
DoDecrypt PROC
    mov  edx, OFFSET msgEncName
    mov  edi, OFFSET inName
    call AskName
    call AskMode
    mov  curMode, eax
    call AskKey
    mov  edx, OFFSET msgDecName
    mov  edi, OFFSET outName
    call AskName
    mov  edx, OFFSET msgOrigName
    mov  edi, OFFSET origName
    call AskName

    mov  edx, OFFSET inName
    mov  edi, OFFSET encBuf
    call ReadFileToBuffer
    jc   ddDone
    cmp  eax, 0
    jne  ddHasData
    mov  edx, OFFSET errEmptyF
    call WriteString
    jmp  ddDone
ddHasData:
    mov  fileLen, eax
    mov  esi, OFFSET encBuf
    mov  edi, OFFSET decBuf
    mov  ecx, fileLen
    call RunCrypt

    mov  edx, OFFSET outName
    mov  esi, OFFSET decBuf
    mov  ecx, fileLen
    call WriteBufferToFile
    jc   ddDone
    mov  edx, OFFSET msgDoneDec
    call WriteString

    ; Show decrypted text preview (shows garbage if wrong key)
    mov  edx, OFFSET msgPreview
    call WriteString
    mov  esi, OFFSET decBuf
    mov  ecx, fileLen
    call ShowText

    ; Compare with original file
    mov  edx, OFFSET origName
    mov  edi, OFFSET origBuf
    call ReadFileToBuffer
    jc   ddDone
    cmp  eax, fileLen
    jne  ddLenDiff
    mov  esi, OFFSET origBuf
    mov  edi, OFFSET decBuf
    mov  ecx, fileLen
    call CompareBuffers
    call ShowCompareResult
    jmp  ddDone
ddLenDiff:
    mov  edx, OFFSET msgLenDiff
    call WriteString
ddDone:
    ret
DoDecrypt ENDP

; Option 5 : DoHexView
DoHexView PROC
    mov  edx, OFFSET msgEncName
    mov  edi, OFFSET inName
    call AskName
    mov  edx, OFFSET inName
    mov  edi, OFFSET encBuf
    call ReadFileToBuffer
    jc   hvDone
    cmp  eax, 0
    jne  hvHasData
    mov  edx, OFFSET errEmptyF
    call WriteString
    jmp  hvDone
hvHasData:
    mov  fileLen, eax
    mov  edx, OFFSET msgHexTitle
    call WriteString
    mov  esi, OFFSET encBuf
    mov  ecx, fileLen
    call ShowHex
hvDone:
    ret
DoHexView ENDP

; Option 6 : DoCompareModes
DoCompareModes PROC
    mov  edx, OFFSET msgInName
    mov  edi, OFFSET inName
    call AskName
    call AskKey

    mov  edx, OFFSET inName
    mov  edi, OFFSET origBuf
    call ReadFileToBuffer
    jc   cmDone
    cmp  eax, 0
    jne  cmHasData
    mov  edx, OFFSET errEmptyF
    call WriteString
    jmp  cmDone
cmHasData:
    mov  fileLen, eax

    mov  esi, OFFSET origBuf
    mov  edi, OFFSET encBuf
    mov  ecx, fileLen
    call CryptNormal
    mov  esi, OFFSET origBuf
    mov  edi, OFFSET decBuf
    mov  ecx, fileLen
    call CryptRolling

    mov  edx, OFFSET msgCmpHead
    call WriteString

    mov  esi, OFFSET encBuf
    mov  ecx, fileLen
    mov  edi, OFFSET freqTable
    call CountStats
    mov  edx, OFFSET lblNormal
    mov  esi, OFFSET encBuf
    mov  ecx, fileLen
    call PrintRow

    mov  esi, OFFSET decBuf
    mov  ecx, fileLen
    mov  edi, OFFSET freqTable
    call CountStats
    mov  edx, OFFSET lblRolling
    mov  esi, OFFSET decBuf
    mov  ecx, fileLen
    call PrintRow
cmDone:
    ret
DoCompareModes ENDP

; ==========================================================================
;  MODULE 9 : MAIN MENU
; ==========================================================================
main PROC
    mov  edx, OFFSET msgBanner
    call WriteString
menuLoop:
    mov  edx, OFFSET msgMenu
    call WriteString
    call ReadDec
    cmp  eax, 1
    je   opt1
    cmp  eax, 2
    je   opt2
    cmp  eax, 3
    je   opt3
    cmp  eax, 4
    je   opt4
    cmp  eax, 5
    je   opt5
    cmp  eax, 6
    je   opt6
    cmp  eax, 7
    je   optExit
    mov  edx, OFFSET errBadChoice
    call WriteString
    jmp  menuLoop
opt1:
    mov  eax, 1
    call DoTextEncrypt
    jmp  menuLoop
opt2:
    mov  eax, 2
    call DoTextEncrypt
    jmp  menuLoop
opt3:
    call DoEncryptFile
    jmp  menuLoop
opt4:
    call DoDecrypt
    jmp  menuLoop
opt5:
    call DoHexView
    jmp  menuLoop
opt6:
    call DoCompareModes
    jmp  menuLoop
optExit:
    exit
main ENDP
END main
