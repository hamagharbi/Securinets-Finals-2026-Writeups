# KeyGen-Me Writeup
**Description:**
A friend locked his favorite picture behind this little program and lost the key. He swears he remembers nothing, not the name and not the serial. Can you get it back for him?

**Author:** [OTC](https://www.linkedin.com/in/mohamed-gharbi-a4196b325)

**Attachment:**
[KeyGen-Me.exe](KeyGen-Me.exe)

![image1](Screenshots/image1.png)

**Flag:** `Securinets{Sw33t5_f0r_my_5w33t!!}`

## Solution

Running the program gives a small window with two fields, a username and a serial key in the format `XXXX-XXXX-XXXX-XXXX-XXXX`, and a Check button:

![image2](Screenshots/image2.png)

We know neither the username nor the serial, and the title tells us what is expected: we have to write a keygen. Before that, we need to reach the code that checks them, and it is buried under three layers.

## **1. Identifying the File**

We start with `DIE`:

![image3](Screenshots/image3.png)

It is a **64-bit PE (PE64)** GUI program built with **Microsoft Visual C/C++ 19.51** and linked with **Microsoft Linker 14.51** (Visual Studio 2026). DIE also flags a generic packer: section #5, `.rsrc`, is compressed and has high entropy. The file is 6.94 MiB, which is large for a window with two text fields.

The Sections view shows where that size comes from:

![image4](Screenshots/image4.png)

`.rsrc` takes `0x6BC000` bytes on disk, almost the whole file. In the hex view of the resource data, one entry starts with the bytes `KAY`. Together with strings such as `onefile` and `python313` in the binary, this is the signature of a **Nuitka onefile** program.

**Key Concepts:**
- **Nuitka**: a compiler that turns Python into C and then into a native binary. The Python code does not survive as bytecode, so `.pyc` decompilers have nothing to work on.
- **Onefile mode**: Nuitka packs the compiled program, the Python runtime and every dependency into one resource. At startup a small launcher extracts them to a temporary folder and runs them from there.

## **2. Extracting the Onefile Payload**

The quick way is to run the program and copy the folder it creates in `%TEMP%` while the window is open:

![image5](Screenshots/image5.png)

The folder `onefile_<pid>_<time>` holds `KeyGen-Me.dll` (7.4 MB), `python313.dll`, the usual `.pyd` modules and a file that is not part of any Python install: `payload.bin` (397,707 bytes). Nuitka 4 onefile runs the compiled program from `KeyGen-Me.dll`, so that is the file to analyse.

The same files can be extracted statically. Resource 27 of type `RCDATA` starts with the 3-byte `KAY` header, followed by one zstd stream. Inside it, each entry is a UTF-16 file name ending in two zero bytes, a u64 size and then the file data:

```python
import os, struct, sys, pefile, zstandard

pe = pefile.PE(sys.argv[1])
rcdata = next(t for t in pe.DIRECTORY_ENTRY_RESOURCE.entries if t.id == 10)
entry = next(e for e in rcdata.directory.entries if e.id == 27).directory.entries[0].data.struct
s = zstandard.ZstdDecompressor().decompressobj().decompress(pe.get_data(entry.OffsetToData, entry.Size)[3:])

os.makedirs("files", exist_ok=True)
pos = 0
while True:
    end = pos
    while s[end:end + 2] != b"\0\0":
        end += 2
    name = s[pos:end].decode("utf-16le")
    if not name:
        break
    size = struct.unpack_from("<Q", s, end + 2)[0]
    pos = end + 10
    open(os.path.join("files", name), "wb").write(s[pos:pos + size])
    print(name, size)
    pos += size
```

```powershell
PS C:\Users\Mohamed\Downloads> python extract_onefile.py KeyGen-Me.exe
KeyGen-Me.dll 7479296
...
payload.bin 397707
python313.dll 6099960
...
```

## **3. Unpacking the Nuitka Modules**

[nuitka-static-unpacker](https://github.com/DimaReverse/nuitka-static-unpacker) reports 0 modules when we give it the outer exe. Given the DLL, it finds the module table:

```powershell
PS C:\Users\Mohamed\Downloads\nuitka-static-unpacker> python nuitka_decompiler.py -s ..\files\KeyGen-Me.dll -o out
```

![image6](Screenshots/image6.png)

It finds 6 modules, but decompiles 0 of the 346 `.pyc` files and finds 0 code objects from the app. That is expected: Nuitka compiled `__main__` to C, so there is no bytecode to give back. Three of the modules, `PyPeLoader`, `RC6Encryption` and `EntropyEncoding`, are public PyPI packages, and the tool writes their names out as files:

![image7](Screenshots/image7.png)

The guessed source of `__main__` in `out\staticaly` is wrong (it has a `class KeyGen-Me` and a `def exec(__)` with "Body not recoverable"). What matters is the module constants:

![image8](Screenshots/image8.png)

![image9](Screenshots/image9.png)

That is the whole module:
- `'zlib'`, `'decompress'`, `'base64'`, `'b64decode'`: two imports done through `__import__`
- `('slice', None, None, -1)`: the slice `[::-1]`, which reverses a string
- `'<lambda>'` and `'__'`: a lambda with one parameter called `__`
- a long base64-looking bytes value
- `'exec'`, `'<string>'` and the original file name `'KeyGen-Me.py'`

Put together, the original script is the pyobfuscator.com loader:

```python
_ = lambda __ : __import__('zlib').decompress(__import__('base64').b64decode(__[::-1]));exec((_)(b'...'))
```

The order of the steps can be checked. Base64-decoding the blob as stored gives noise. Reversed first, it decodes to bytes starting with `78 9C`, a zlib header.

## **4. Decoding the Loader**

The constants file cuts the blob short (`...`) in entry `[8]`, but the "Strings extracted" list below it has the full value. Pasting it into CyberChef with **Reverse**, **From Base64** and **Zlib Inflate** gives the hidden script:

![image10](Screenshots/image10.png)

The same in Python, with the blob copied from the constants:

```python
import base64, zlib

blob = (
    b"8yGlSNA/6XQZWpu+E4wuwNN8+eLeLweWv1xTmJcsseTjgnbbgvtbG25127rpbrbfy+pGZZU3hk9T"
    b"lbxUKyxPem1xXSmiPrcw6X8mmw3cnUK2z5/vofWLwW410u8ZbaoWpuvpyog58gg89ercs0VwdQXJ"
    b"gGLoxt7As4dj4ByxDzlEQdrZvR+V+L4/+0R54JkzI78gGxL5kErgbHyF2D89AcQ5lZZg7TpVWMGM"
    b"4dH4bQ71OA1QoPRL0heger6bi31SpkxQlZ5FNrOuJjjEcLHVW7R9hhdfRcQSasvQ58wAY7iHPHj8"
    b"VRdSFYDJcCUbYsCl+4WJ5gfajlNs09Nff+K/XFutPI3FYsJlBMZGlEYIbIKwMuF8MCIeUCrkp7lD"
    b"PK3LjHSGNCH1EavHL9BQ457CQgpxM6P4b4TTQOGIZQYdMOQSrGd+PRiU5dXbcjHd2Pc8/IKDw/BS"
    b"+g5htaBvE3rZkMpV6J/Vmy59+KpTbDewTa3lyrfrffEpQ538moCW2SS9iumLrKhQllfTFtaQ6myK"
    b"RytWQxbywT1Uhu8PjINK9Hbj51CMKAZn2CYk1A8mk/CD8ahiGtb477777iLIZRIp2Yjf/GLtxFZs"
    b"dSNmmMkqXXrWNxSkkQiP0qcBlAhiGtB8veufQAzmv99UtxJe"
)

print(zlib.decompress(base64.b64decode(blob[::-1])).decode())
```

![image11](Screenshots/image11.png)

The names were replaced with strings of `I` and `l` (Carbon, a Python renamer; the names change on every build). After renaming each piece by what it does:

```python
SEED = 0x213FD4A3A95C589E

def xor_decrypt(data, key):
    random.seed(key)
    return bytes(b ^ random.randint(0, 255) for b in data)

data1 = xor_decrypt(encrypted_data1, SEED)
data2 = xor_decrypt(encrypted_data2, SEED)
rc6 = RC6Encryption(b'7C5A927991DCF70987D630762F7B6A36')
load(BytesIO(decompress(rc6.data_decryption_CBC(entropy_decode2(bytearray(data1)), data2))))
```

`payload.bin` is laid out as `[u32 len(data1)][data1][data2]`. Both parts are XORed with Python's `random` seeded by a constant. `data1` is the program: gzip-compressed, encrypted with RC6 in CBC mode, then entropy-encoded. `data2` is the RC6 IV. `load` comes from PyPeLoader, which maps a PE in memory and runs it inside the Python process, so the real program never touches the disk.

## **5. Decrypting the Payload**

We run the same steps and write the result to a file instead of calling `load`. The two modules come from PyPI (`pip install RC6Encryption EntropyEncoding`):

```python
import gzip, random, struct
from EntropyEncoding import entropy_decode2
from RC6Encryption import RC6Encryption

SEED = 0x213FD4A3A95C589E
RC6_KEY = b"7C5A927991DCF70987D630762F7B6A36"


def xor_decrypt(data, key):
    random.seed(key)
    return bytes(b ^ random.randint(0, 255) for b in data)


raw = open(r"files\payload.bin", "rb").read()
n = struct.unpack_from("<I", raw)[0]
data1 = xor_decrypt(raw[4:4 + n], SEED)
data2 = xor_decrypt(raw[4 + n:], SEED)

pe = gzip.decompress(RC6Encryption(RC6_KEY).data_decryption_CBC(entropy_decode2(bytearray(data1)), data2))
open("KeyGen-Me-extracted.exe", "wb").write(pe)
print(len(pe), "bytes, starts with", pe[:2])
```

```powershell
PS C:\Users\Mohamed\Downloads> python decrypt_payload.py
250880 bytes, starts with b'MZ'
```

## **6. Unpacking Nebula**

`KeyGen-Me-extracted.exe` is packed again. Its sections are `NBL0`, `NBL1` and `NBL2`, and its pack header starts with `NBL!`. It is a UPX fork: the stub is UPX's, but the header magic, the method byte and the compressed stream are changed, so `upx -d` and LZMA tools refuse it.

The stub still behaves like UPX's, so we unpack it the usual way. At the end of the stub in `NBL1`, IDA shows the UPX epilogue: a loop that clears the stack (`push 0` / `cmp rsp, rax` / `jnz`), the stack restore, then a far `jmp` into `NBL0`, which is the original entry point (OEP):

![image12](Screenshots/image12.png)

We open the file in x64dbg and go to that jump with Ctrl+G. ASLR changes the base on every run; the jump is at RVA `0x57CA3`, here `00007FF7BA217CA3`:

![image13](Screenshots/image13.png)

We set a breakpoint on it with F2:

![image14](Screenshots/image14.png)

We run with F9. The stub decompresses the program and stops on our breakpoint:

![image15](Screenshots/image15.png)

One step over (F8) takes the jump, and RIP is now on the OEP, `00007FF7BA1C6C70` (RVA `0x6C70`):

![image16](Screenshots/image16.png)

With the process paused there, we attach Scylla, set the OEP, click **IAT Autosearch** then **Get Imports**:

![image17](Screenshots/image17.png)

Scylla finds the IAT at RVA `0x17000` with 98 valid APIs from `gdi32`, `kernel32`, `shell32`, `user32` and `bcrypt`. The 3 unresolved entries do not matter for static analysis. **Dump** then **Fix Dump** gives `KeyGen-Me-extracted_dump_SCY.exe`. The `bcrypt` imports already tell us that Windows CNG crypto is involved.

## **7. The Check Handler**

In IDA, the window procedure leads to the handler of the Check button:

![image18](Screenshots/image18.png)

The handler drops every whitespace character from both fields and uppercases the serial, then calls two checks:

```c
if ( check_username(user)
  && check_serial(user, user_len, serial, serial_len, &out) == 1 )
{
  if ( open_file(user, serial) )
    MessageBoxA(hWnd, aCorrect, ...);
  else
    MessageBoxA(hWnd, aError, ...);
}
else
{
  MessageBoxA(hWnd, aWrong, ...);
}
```

There are three outcomes: **Wrong** when a check fails, **Correct** when the flag is decrypted, and **Error** when both checks pass but the decryption fails. That last one matters later.

## **8. The Username VM**

![image19](Screenshots/image19.png)

`check_username` wants exactly 13 characters. It then runs a tiny virtual machine: for 52 steps, it calls one of 4 handlers from the table at `off_7FF7BA204F00`, chosen by `i & 3`, with the byte `i` of the program at `qword_7FF7BA1D7400` (RVA `0x17400`). The state holds the username (`v3`), an accumulator (`v4`) and a difference flag (`v5`), and the username is valid when the flag stays 0.

The four handlers are short:

| Handler | Does |
|---|---|
| 0 | `acc = user[arg]` |
| 1 | `acc ^= arg` |
| 2 | `acc += arg` |
| 3 | `diff \|= acc ^ arg` |

So the program is 13 groups of 4 bytes `[index, xor_key, add_key, expected]`, and each group checks `(user[index] ^ xor_key) + add_key == expected`. Every character has its own keys, and the check inverts directly: `user[index] = (expected - add_key) ^ xor_key`.

We copy the 52 bytes from IDA (select them and use Shift+E) and invert:

```python
VM_CODE = bytes([
    0x00, 0x20, 0x64, 0xcc, 0x01, 0x86, 0x95, 0x47, 0x02, 0xed, 0x5e, 0xdf,
    0x03, 0xd1, 0x33, 0xea, 0x04, 0x89, 0xdd, 0x81, 0x05, 0xb5, 0xa0, 0x99,
    0x06, 0x76, 0xa7, 0xee, 0x07, 0x67, 0x9b, 0x9c, 0x08, 0x7a, 0x8e, 0xd7,
    0x09, 0x55, 0x49, 0xc1, 0x0a, 0x3e, 0x7d, 0x8a, 0x0b, 0xd6, 0x4d, 0x44,
    0x0c, 0x14, 0x50, 0x85,
])
user = bytes(((VM_CODE[i + 3] - VM_CODE[i + 2]) & 0xFF) ^ VM_CODE[i + 1] for i in range(0, 52, 4))
print(user.decode())
```

```powershell
PS C:\Users\Mohamed\Downloads> python username.py
H4lf-L1f3-3!!
```

## **9. Deflattening check_serial**

The second check, `sub_7FF7BA1C5A90`, does not decompile into anything readable. Its graph shows why:

![image20](Screenshots/image20.png)

This is **control-flow flattening**. The state variable lives at `[rbp-14h]`. The dispatcher at the top is a binary search on it built from `sub`/`jg`/`jz`. Every real block sits at the bottom and ends with a `jmp` to one pre-dispatcher, which loops back to the top. That is the shape of OLLVM's `-fla`, and [MODeflattener](https://github.com/mrT4ntr4/MODeflattener) handles it.

**Key Concepts:**
- **Control-flow flattening**: every basic block of the function is put under one big `switch`. Each block sets a state variable to the number of the next block and jumps back to the dispatcher, so the graph no longer shows which block follows which.
- **Deflattening**: for each real block, compute which state value it sets, find the block that value leads to, and patch a direct jump between the two. The dispatcher becomes dead code and is replaced with NOPs.

MODeflattener runs on miasm and needs `pyparsing==2.4.7`. On a PE it crashes twice. First with `'Shdr' object has no attribute 'sh'`, because it reads the section of the entry point through ELF fields. Then with `OSError: [Errno 22] Invalid argument` when it writes the patches: it turns addresses into file offsets by subtracting `bin_base_addr`, which is an RVA minus a file offset (`0xc00` here). The patch addresses include the image base (`0x7ff7ba1c...`), so the result is not a valid file position. The fix asks miasm for the real virtual-address-to-offset conversion:

```diff
-    section_ep = cont.bin_stream.bin.virt.parent.getsectionbyvad(cont.entry_point).sh
+    section_ep = cont.bin_stream.bin.virt.parent.getsectionbyvad(cont.entry_point)
     bin_base_addr = section_ep.addr - section_ep.offset
     _log.info('bin_base_addr: %#x' % bin_base_addr)
 
+    def va_to_file_offset(va):
+        binobj = cont.bin_stream.bin
+        if hasattr(binobj, "virt2off"):
+            return binobj.virt2off(va)
+        return va - bin_base_addr
+
     machine = Machine(cont.arch)
...
             if patches:
                 for offset, data in patches.items():
-                    fpatch.seek(offset - bin_base_addr)
+                    fpatch.seek(va_to_file_offset(offset))
                     fpatch.write(data)
```

Then we run it on the dump, with the address of `check_serial` in it:

```powershell
PS C:\Users\Mohamed\Downloads\MODeflattener> python .\modeflattener.py ..\KeyGen-Me-extracted_dump_SCY.exe KeyGen-Me-deflatenned.exe 0x00007FF7BA1C5A90
```

![image21](Screenshots/image21.png)

It finds 51 relevant blocks (50 cases and the tail), links them directly, NOPs the dispatcher (the backbone from `0x7ff7ba1c5aba` to `0x7ff7ba1c613d`) and saves `KeyGen-Me-deflatenned.exe`.

## **10. Reading check_serial**

Loaded in IDA, the deflattened function now decompiles as plain loops:

![image22](Screenshots/image22.png)

The signature is `check_serial(user, user_len, serial, serial_len, out)`. Two locals stand out: `v15`, a 2648-byte buffer, and `v16`, an array used as a permutation of 0..63.

![image23](Screenshots/image23.png)

`v35 = -112115042` is what is left of the state variable. Then:
- `sub_7FF7BA1C5720(user, len)` hashes the username, and `sub_7FF7BA1C57B0(v15, hash)` seeds a random generator whose state lives in `v15`.
- `v16` is filled with 0..63 and shuffled: for `i` from 1 to 63, swap `v16[i]` with `v16[below(i + 1)]`, where `below(n)` (`sub_7FF7BA1C5840`) draws a number in `[0, n)`.
- `v20` gets 3 bits set, at positions `v16[0]`, `v16[1]` and `v16[2]`. This is a random error vector of weight 3, call it `e'`.
- `v23` gets 32 random bits, one `below(2)` each. This is a random message, call it `m'`.

![image24](Screenshots/image24.png)

- The generator is seeded again with the same hash, and 32 rows of 32 random bits are written to `v15[2520 + 4 * i]`. This is a 32x32 bit matrix, call it `P`.
- `v22` is the XOR of the rows of `P` selected by the bits of `m'`, that is `m' * P`.
- `v19 = (v22 << 32) | m'`, then `v19 ^= e'`.

So the function builds the generator matrix `G = [I | P]` of a binary linear code with length 64 and dimension 32. A message `m` (32 bits) is encoded as the 64-bit codeword `mG = (mP << 32) | m`. `v19` is the codeword of `m'` with 3 bits flipped, call it `rho = m'G ^ e'`. All of this depends only on the username.

Then the serial is parsed:

![image25](Screenshots/image25.png)

- It must be 24 characters long, with `-` (45) at every position where `i % 5 == 4`, so at 4, 9, 14 and 19.
- Every other character goes through `sub_7FF7BA1C58D0`, which returns its index in `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (Crockford base32) or -1. The 20 symbols of 5 bits are shifted into a 128-bit value `v13:v14`, most significant first. That makes 100 bits:

```
[ chk : 4 ][ m : 32 ][ e : 64 ]
```

`v17` is `e` (the low 64 bits), `v25` is `m`, and `HIDWORD(v13)` is `chk`.

The long condition at line 108 folds `e ^ m` by 32, 16, 8 and 4 bits and compares the low nibble with `chk`. It is a 4-bit checksum, the XOR of the 24 nibbles of `m` and `e`.

![image26](Screenshots/image26.png)

- `e` must have exactly 8 bits set.
- `v18 = (m * P << 32) | m`, the codeword `mG`.
- `*out = e ^ mG`.
- It returns `rho ^ e ^ mG == 0xD7C1D9C694DE3687`.

The four helpers are not custom code. They are MSVC's C++ standard library, inlined:

| Helper | What it does | Is |
|---|---|---|
| `sub_7FF7BA1C5720` | FNV-1a 64 over the bytes, truncated to 32 bits | `std::hash<std::string>`, used as the seed |
| `sub_7FF7BA1C57B0` | `mt[i] = 0x6C078965 * (p ^ p >> 30) + i`, then twist and tempering | `std::mt19937` |
| `sub_7FF7BA1C5840` | `x * n`, reject if the low 32 bits are below `(2^32 - n) % n`, return the high 32 bits | `_Rng_from_urng_v2` (Lemire's method), used by `shuffle` and `uniform_int_distribution` |
| `sub_7FF7BA1C58D0` | index of a character in `0123456789ABCDEFGHJKMNPQRSTVWXYZ` | Crockford base32 |

Rearranged, the check says: `mG ^ e == TARGET ^ rho`. Call the right side `C`. It is a fixed 64-bit value once the username is known. The serial is valid when `mG` is a codeword at Hamming distance exactly 8 from `C`, with `e` the difference.

That is **syndrome decoding**, the hard problem behind the McEliece cryptosystem. With a [64, 32] code, there are 2^32 codewords and C(64, 8) = 4.4 x 10^9 error patterns of weight 8, so on average about one codeword sits at distance 8 from a given word. For this username there is exactly one, so there is exactly one valid serial.

## **11. Where the Flag Comes From**

When both checks pass, the handler calls `open_file(user, serial)`:

![image27](Screenshots/image27.png)

![image28](Screenshots/image28.png)

`open_file` derives a key from the username and serial, decrypts a blob with it (`sub_7FF7BA1C1590`), and checks that the result starts with `FF D8`, the start of a JPEG. If it does, it writes `%TEMP%\flag.jpg` and opens it. The key derivation is `sub_7FF7BA1C13C0`:

![image29](Screenshots/image29.png)

![image30](Screenshots/image30.png)

It opens an HMAC provider (`dwFlags = 8` is `BCRYPT_ALG_HANDLE_HMAC_FLAG`) for SHA-512 and calls `BCryptDeriveKeyPBKDF2` with:
- password: the serial (`a3`)
- salt: the username (`a2`)
- iterations: `0xF4240` = 1,000,000
- output: 48 bytes

![image31](Screenshots/image31.png)

![image32](Screenshots/image32.png)

![image33](Screenshots/image33.png)

`sub_7FF7BA1C1590` opens AES, sets the chaining mode (the property value is 0x20 bytes long, the size of `L"ChainingModeCBC"`), imports the first 32 bytes as the key, and decrypts the 0x2DAB0 (187,056) bytes at `byte_7FF7BA1D7440` with the last 16 bytes as the IV (`dwFlags = 1` is `BCRYPT_BLOCK_PADDING`):

```
key || iv = PBKDF2-HMAC-SHA512(password = serial, salt = username, 1,000,000 iterations, 48 bytes)
flag.jpg  = AES-256-CBC-Decrypt(key, iv, blob)
```

This is why patching `check_serial` to return 1 is not enough: the program then says **Error**, because the key comes from the serial we typed, and only the real serial decrypts the image. One PBKDF2 also costs about a second, so trying serials against the blob is out of the question. We have to compute the serial.

## **12. Writing the Keygen**

The plan:
1. Recompute `G` and `rho` exactly as the program does for `H4lf-L1f3-3!!`. This needs a bit-exact copy of MSVC's `std::hash`, `std::mt19937` and Lemire's `below`, including the order of the draws.
2. `C = TARGET ^ rho`.
3. Decode: find `m` such that `C ^ mG` has weight 8. That value is `e`.
4. Compute the checksum and encode `[chk][m][e]` in base32 with dashes.

For step 3 we use **information set decoding** (Prange's algorithm). Pick 32 random positions out of 64 and assume none of the 8 error bits is among them. On those positions `mG` equals `C`, which is a system of 32 linear equations in the 32 bits of `m`; Gaussian elimination over GF(2) solves it. Then check whether `C ^ mG` has weight 8. A random pick misses all 8 error bits with probability C(56,32) / C(64,32), about 1 in 350, so a few hundred tries are enough. (Walking all 2^32 messages in C, in Gray code order so each step is a single XOR of one row of `G`, also works and takes about 15 seconds.)

The full solver:

```python
import random

VM_CODE = bytes([
    0x00, 0x20, 0x64, 0xcc, 0x01, 0x86, 0x95, 0x47, 0x02, 0xed, 0x5e, 0xdf,
    0x03, 0xd1, 0x33, 0xea, 0x04, 0x89, 0xdd, 0x81, 0x05, 0xb5, 0xa0, 0x99,
    0x06, 0x76, 0xa7, 0xee, 0x07, 0x67, 0x9b, 0x9c, 0x08, 0x7a, 0x8e, 0xd7,
    0x09, 0x55, 0x49, 0xc1, 0x0a, 0x3e, 0x7d, 0x8a, 0x0b, 0xd6, 0x4d, 0x44,
    0x0c, 0x14, 0x50, 0x85,
])
TARGET = 0xD7C1D9C694DE3687
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
M32 = 0xFFFFFFFF


def recover_username():
    return bytes(((VM_CODE[i + 3] - VM_CODE[i + 2]) & 0xFF) ^ VM_CODE[i + 1] for i in range(0, 52, 4))


def mt19937(seed):
    mt = [seed]
    for i in range(1, 624):
        mt.append((0x6C078965 * (mt[-1] ^ (mt[-1] >> 30)) + i) & M32)
    while True:
        for i in range(624):
            y = (mt[i] & 0x80000000) | (mt[(i + 1) % 624] & 0x7FFFFFFF)
            mt[i] = mt[(i + 397) % 624] ^ (y >> 1) ^ (0x9908B0DF if y & 1 else 0)
        for y in mt:
            y ^= y >> 11
            y ^= (y << 7) & 0x9D2C5680
            y ^= (y << 15) & 0xEFC60000
            yield y ^ (y >> 18)


def below(rng, n):
    p = next(rng) * n
    if (p & M32) < n:
        while (p & M32) < ((1 << 32) - n) % n:
            p = next(rng) * n
    return p >> 32


def serial_for(user, rnd=random):
    h = 0xCBF29CE484222325
    for b in user:
        h = ((h ^ b) * 0x100000001B3) & (2**64 - 1)
    seed = h & M32

    rng = mt19937(seed)
    perm = list(range(64))
    for t in range(1, 64):
        o = below(rng, t + 1)
        perm[t], perm[o] = perm[o], perm[t]
    e1 = (1 << perm[0]) | (1 << perm[1]) | (1 << perm[2])
    m1 = sum(below(rng, 2) << i for i in range(32))
    rng = mt19937(seed)
    G = [(1 << i) | (sum(below(rng, 2) << j for j in range(32)) << 32) for i in range(32)]

    def mul(m):
        v = 0
        for i in range(32):
            if m >> i & 1:
                v ^= G[i]
        return v

    C = TARGET ^ mul(m1) ^ e1
    while True:
        eqs = [sum((G[i] >> j & 1) << i for i in range(32)) | (C >> j & 1) << 32
               for j in rnd.sample(range(64), 32)]
        for b in range(32):
            p = next((k for k in range(b, 32) if eqs[k] >> b & 1), None)
            if p is None:
                break
            eqs[b], eqs[p] = eqs[p], eqs[b]
            eqs = [q ^ eqs[b] if k != b and q >> b & 1 else q for k, q in enumerate(eqs)]
        else:
            m = sum((q >> 32 & 1) << i for i, q in enumerate(eqs))
            e = C ^ mul(m)
            if bin(e).count("1") == 8:
                break

    x = e ^ m
    for s in (32, 16, 8, 4):
        x ^= x >> s
    acc = (x & 0xF) << 96 | m << 64 | e
    s = "".join(ALPHABET[acc >> 5 * (19 - i) & 31] for i in range(20))
    return "-".join(s[i:i + 4] for i in range(0, 20, 4))


if __name__ == "__main__":
    user = recover_username()
    print(user.decode(), serial_for(user))
```

Block by block:
- `recover_username` is the VM inversion from section 8.
- `mt19937` is a generator copy of `std::mt19937`: the seeding loop with `0x6C078965`, the twist over 624 words and the four tempering steps.
- `below` is MSVC's Lemire draw. It must reject the same values as the program, or every draw after the first rejection goes out of sync.
- In `serial_for`, the first lines are FNV-1a 64 truncated to 32 bits, the `std::hash` seed. Then come the shuffle that places `e1` (`e'`), the 32 draws of `m1` (`m'`), and the reseed that draws the 32 rows of `P`. Each row of `G` is stored as a 64-bit integer: bit `i` for the identity part, `P[i] << 32` for the rest.
- `mul(m)` is the encoding `mG`, an XOR of the rows selected by `m`.
- `C = TARGET ^ rho`, with `rho = m1 G ^ e1`.
- The `while` loop is Prange. Each equation is one chosen column `j`: bits 0 to 31 hold column `j` of `G`, bit 32 holds bit `j` of `C`. Gauss-Jordan elimination over GF(2) either finds a singular system (`break`, new pick) or leaves `m` in bit 32 of each equation. If `C ^ mG` has weight 8, it is the answer.
- The last lines compute the checksum (the same fold as the program), build the 100-bit value and write it as 20 base32 symbols in groups of 4.

```powershell
PS C:\Users\Mohamed\Downloads> python solve.py
H4lf-L1f3-3!! 9HQW-QMD0-0808-G060-M020
```

It runs in under half a second.

## **13. Getting the Flag**

We enter the username and the serial:

![image34](Screenshots/image34.png)

After about a second of PBKDF2, the program says **Correct**:

![image35](Screenshots/image35.png)

and opens `%TEMP%\flag.jpg`:

![image36](Screenshots/image36.png)

```
Securinets{Sw33t5_f0r_my_5w33t!!}
```

## Shortcuts That Do Not Work

- **Patching the checks.** `check_serial` returning 1 gives **Error**, because the AES key comes from the serial that was typed.
- **Brute-forcing serials.** There are about 2^64 well-formed serials (right checksum, weight-8 `e`), and one of them is valid.
- **Reading `rho` in a debugger.** With `C` known and `G = [I | P]`, each weight-8 `e` gives a candidate `m = low32(C ^ e)`, so there are C(64, 8) = 4.4 x 10^9 candidates. Testing them against the image costs one PBKDF2 each, about 13 years on a 12-core CPU. Testing them with `check_serial` copied out of the dump runs at about 33,000 per second per core, because every call reruns the KeyGen. That is roughly 3 hours on 12 cores, and it already needs the whole scheme understood except `P`.

A debugger can replace step 1 of the keygen: break inside `check_serial` and read `P` and `rho` from its locals instead of emulating the RNG. The decoding in step 3 still has to be written, so every route to the flag goes through a keygen.

## Farewell

That's it for Securinets Finals CTF 2026. I hope you enjoyed my tasks during the Quals and the Finals, and see you at the next opportunity!
