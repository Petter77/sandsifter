from capstone import *
import sys
from binascii import unhexlify
import os.path

if os.path.exists(sys.argv[1]):
    with open(sys.argv[1], 'rb') as f:
        byte_string = f.read().hex()
else:
    byte_string = sys.argv[1]

md = Cs(CS_ARCH_X86, CS_MODE_64)
try:
    (address, size, mnemonic, op_str) = next(md.disasm_lite(unhexlify(byte_string), 0, 1))
except StopIteration:
    mnemonic="(unk)"
    op_str=""
    size = 0

print("%s %s" % (mnemonic, op_str))
print(byte_string[:size*2])
print("%d bytes" % size)
