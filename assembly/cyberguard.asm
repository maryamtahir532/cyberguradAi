
org 100h

jmp start

attempts db 0
riskScore db 0

msg1 db 'CyberGuard 8086 Risk Analyzer', 13, 10, '$'
inputMsg db 13, 10, 'Enter Failed Login Attempts (0-99): $'
msg2 db 13, 10, 'Risk Score: $'
highMsg db 13, 10, 'Risk Level: HIGH$'
mediumMsg db 13, 10, 'Risk Level: MEDIUM$'
lowMsg db 13, 10, 'Risk Level: LOW$'
invalidMsg db 13, 10, 'Invalid Input! Enter 0-99 only.$'

start:
    mov ax, cs
    mov ds, ax

    mov ah, 09h
    mov dx, offset msg1
    int 21h

    mov ah, 09h
    mov dx, offset inputMsg
    int 21h

    mov ah, 0Ah
    mov dx, offset inputBuffer
    int 21h

    cmp inputBuffer+1, 1
    jb INVALID

    cmp inputBuffer+1, 2
    ja INVALID

    mov al, inputBuffer+2
    cmp al, '0'
    jb INVALID
    cmp al, '9'
    ja INVALID
    sub al, '0'

    mov bl, al

    cmp inputBuffer+1, 1
    je CALCULATE

    mov al, inputBuffer+3
    cmp al, '0'
    jb INVALID
    cmp al, '9'
    ja INVALID
    sub al, '0'

    mov cl, al
    mov al, bl
    mov dl, 10
    mul dl
    add al, cl
    mov bl, al

CALCULATE:
    mov attempts, bl

    mov al, attempts
    mov bl, 20
    mul bl

    cmp ax, 100
    jbe STORE_SCORE

    mov ax, 100

STORE_SCORE:
    mov riskScore, al

    mov ah, 09h
    mov dx, offset msg2
    int 21h

    mov al, riskScore
    mov ah, 0
    mov bl, 100
    div bl

    mov cl, ah

    cmp al, 0
    je TWO_DIGITS

    add al, 30h
    mov dl, al
    mov ah, 02h
    int 21h

TWO_DIGITS:
    mov al, cl
    aam
    add ax, 3030h
    mov bx, ax

    mov dl, bh
    mov ah, 02h
    int 21h

    mov dl, bl
    mov ah, 02h
    int 21h

    mov al, riskScore
    cmp al, 60
    jae HIGH

    cmp al, 30
    jae MEDIUM

    jmp LOW

HIGH:
    mov ah, 09h
    mov dx, offset highMsg
    int 21h
    jmp EXIT

MEDIUM:
    mov ah, 09h
    mov dx, offset mediumMsg
    int 21h
    jmp EXIT

LOW:
    mov ah, 09h
    mov dx, offset lowMsg
    int 21h
    jmp EXIT

INVALID:
    mov ah, 09h
    mov dx, offset invalidMsg
    int 21h

EXIT:
    mov ah, 4Ch
    int 21h

inputBuffer db 3, 0, 3 dup(0)
