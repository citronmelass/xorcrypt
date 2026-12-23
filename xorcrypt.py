import argparse
import sys
import re

def parse_input(filepath, input_format):
 """Läser in shellcode från fil i antingen binärt format eller textformat."""
 try:
    if input_format == "raw":
        with open(filepath, "rb") as f:
            return f.read()
    elif input_format == "text":
        with open(filepath, "r", encoding="utf-8") as f:
            content = f.read()
        #Rensar bort vanliga C/Python-formateringar som \x, 0x, kommatecken och mellanslag
        cleaned = re.sub(r'(\\x|0x|[\s,;"{}\[\]])', '', content)
        return bytes.fromhex(cleaned)
 except FileNotFoundError:
    print(f"[!] Fel: Filen '{filepath}' hittades inte.", file=sys.stderr)
    sys.exit(1)
 except ValueError:
    print("[!] Fel: Kunde inte tolka textfilen som giltig hex-data.", file=sys.stderr)
    sys.exit(1)

def parse_key(key_str):
    """Omvandlar nyckeln (hex eller vanlig text)till bytes."""
    if key_str.startswith("0x") or key_str.startswith("\\x"):
        cleaned = key_str.replace("0x", "").replace("\\x", "")
        try:
            return bytes.fromhex(cleaned)
        except ValueError:
            print("[!] Fel: Ogiltig hex-nyckel.", file=sys.stderr)
            sys.exit(1)
    return key_str.encode("utf-8")

def xor_encrypt(data, key):
    """Utför XOR-kryptering med en nyckel på 1 eller flera bytes"""
    encrypted = bytearray()
    key_len = len(key)
    for i, byte in enumerate(data):
        encrypted.append(byte ^ key[i % key_len])
    return bytes(encrypted)    

def format_output(data, output_format):
    """Formaterar de krypterade bytsen enligt valt output-format."""
    if output_format == "raw":
        return data
    elif output_format == "python":
        hex_str  = "".join(f"\\x{b:02x}" for b in data)
        return f'shellcode = b"{hex_str}"\n'.encode("utf-8")
    elif output_format == "c":
        hex_arr = ", ".join(f"0x{b:02x}" for b in data)
        return f"unsigned char shellcode[] = {{ {hex_arr} }};\n".encode("utf-8")

def main():
    parser = argparse.ArgumentParser(
        description="CLI-verktyg för att OXR-kryptera shellcode."
    )
    parser.add_argument("--in", dest="input", required=True, help="Sökväg till indatafil med shellcode")
    parser.add_argument("-k", "--key", required=True, help="XOR-nyckel (t.ex 'secret' eller '0x41' eller 'Oxdeadbeef')")
    parser.add_argument(
        "--in-format", dest="input_format", choices=["raw", "text"], default="raw",
        help="Format på indatafilen: 'raw' (binär) eller 'text' hex-sträng). Standard: raw"
    )
    parser.add_argument(
        "--format", dest="output_format", choices=["raw", "python", "c"], default="c",
        help="Utdataformat: 'raw, 'python' eller 'c'. Standard c"
    )
    parser.add_argument("--out", dest="output", help="Sökväg till utdatafil (skriver till terminalen om den utelämnas)")

    args = parser.parse_args()

    raw_shellcode = parse_input(args.input, args.input_format)
    key_bytes = parse_key(args.key)
    encrypted_data = xor_encrypt(raw_shellcode, key_bytes)
    formatted_output = format_output(encrypted_data, args.output_format)

    if args.output:
        with open(args.output, "wb") as f:
            f.write(formatted_output)
        print(f"[+] Krypterad shellcode sparades till '{args.output}' ({len(encrypted_data)} bytes).")
    else: 
        if args.output_format == "raw":
            sys.stdout.buffer.write(formatted_output)
        else:
            print(formatted_output.decode("utf-8"), end="")

if __name__ == "__main__":
    main()
            
