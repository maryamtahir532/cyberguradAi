
from keystone import Ks, KS_ARCH_X86, KS_MODE_16
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_INTR

CODE_ADDRESS = 0x1000
DATA_ADDRESS = 0x2000
MEMORY_SIZE = 0x1000

def run_assembly(attempts):
    attempts = int(attempts)

    if not 0 <= attempts <= 99:
        raise ValueError("Attempts must be between 0 and 99.")

    assembly_code = """
        mov al, byte ptr [0x2000]
        mov bl, 20
        mul bl
        cmp ax, 100
        jbe score_ready
        mov ax, 100

    score_ready:
        mov byte ptr [0x2001], al
        cmp al, 60
        jae high

        cmp al, 30
        jae medium

        mov byte ptr [0x2002], 0
        jmp done

    medium:
        mov byte ptr [0x2002], 1
        jmp done

    high:
        mov byte ptr [0x2002], 2

    done:
        int 0x80
    """

    assembler = Ks(KS_ARCH_X86, KS_MODE_16)
    machine_code, _ = assembler.asm(assembly_code, CODE_ADDRESS)
    machine_code = bytes(machine_code)

    emulator = Uc(UC_ARCH_X86, UC_MODE_16)
    emulator.mem_map(CODE_ADDRESS, MEMORY_SIZE)
    emulator.mem_map(DATA_ADDRESS, MEMORY_SIZE)

    emulator.mem_write(CODE_ADDRESS, machine_code)
    emulator.mem_write(DATA_ADDRESS, bytes([attempts, 0, 0]))

    def stop_execution(uc, int_number, user_data):
        if int_number == 0x80:
            uc.emu_stop()

    emulator.hook_add(UC_HOOK_INTR, stop_execution)
    emulator.emu_start(CODE_ADDRESS, CODE_ADDRESS + len(machine_code))

    result = emulator.mem_read(DATA_ADDRESS + 1, 2)
    score = result[0]
    risk_code = result[1]

    risk_levels = {
        0: "LOW",
        1: "MEDIUM",
        2: "HIGH"
    }

    return {
        "attempts": attempts,
        "score": score,
        "risk_level": risk_levels[risk_code],
        "engine": "8086 Unicorn Emulator"
    }
