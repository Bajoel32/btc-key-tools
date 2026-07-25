import hashlib
import binascii
import ecdsa

def base58_encode(b):
    """
    Implementasi sederhana Base58 encoding.
    """
    alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    base_count = len(alphabet)
    encode = ''
    
    if isinstance(b, str):
        b = bytearray(b, 'utf-8')
    
    # Konversi bytes ke integer
    val = int.from_bytes(b, 'big')
    
    while val > 0:
        val, mod = divmod(val, base_count)
        encode = alphabet[mod] + encode
    
    # Tambahkan padding untuk byte nol di depan (leading zeros)
    n_pad = 0
    for byte in b:
        if byte == 0:
            n_pad += 1
        else:
            break
    
    return alphabet[0] * n_pad + encode

def get_litecoin_address(private_key_hex):
    """
    Mengubah 64-char hex private key menjadi alamat Litecoin (P2PKH).
    """
    # 1. Decode Private Key dari Hex ke Bytes
    try:
        private_key_bytes = binascii.unhexlify(private_key_hex)
    except binascii.Error:
        return "Error: Private key harus berupa string heksadesimal yang valid."

    # 2. Dapatkan Public Key menggunakan kurva secp256k1
    sk = ecdsa.SigningKey.from_string(private_key_bytes, curve=ecdsa.SECP256k1)
    vk = sk.verifying_key
    
    # Menggunakan Compressed Public Key (Standar modern)
    # Format: 0x02 + x (jika y genap) atau 0x03 + x (jika y ganjil)
    point = vk.pubkey.point
    if point.y() % 2 == 0:
        prefix = b'\x02'
    else:
        prefix = b'\x03'
    
    public_key_bytes = prefix + point.x().to_bytes(32, 'big')

    # 3. SHA-256 pada Public Key
    sha256_bpk = hashlib.sha256(public_key_bytes).digest()

    # 4. RIPEMD-160 pada hasil SHA-256
    # Catatan: hashlib.new('ripemd160') memerlukan dukungan OpenSSL
    ripemd160 = hashlib.new('ripemd160')
    ripemd160.update(sha256_bpk)
    public_key_hash = ripemd160.digest()

    # 5. Tambahkan Network Byte Litecoin (0x30 untuk Mainnet)
    # 0x30 heksadesimal = 48 desimal. Ini menghasilkan awalan 'L' pada alamat
    network_byte = b'\x30'
    payload = network_byte + public_key_hash

    # 6. Hitung Checksum (Double SHA-256)
    first_sha = hashlib.sha256(payload).digest()
    second_sha = hashlib.sha256(first_sha).digest()
    checksum = second_sha[:4]

    # 7. Gabungkan Payload dan Checksum
    address_bytes = payload + checksum

    # 8. Encode ke Base58
    return base58_encode(address_bytes)

def get_peercoin_address(private_key_hex):
    """
    Mengubah 64-char hex private key menjadi alamat Peercoin (P2PKH).
    """
    # 1. Decode Private Key dari Hex ke Bytes
    try:
        private_key_bytes = binascii.unhexlify(private_key_hex)
    except binascii.Error:
        return "Error: Private key harus berupa string heksadesimal yang valid."

    # 2. Dapatkan Public Key menggunakan kurva secp256k1
    sk = ecdsa.SigningKey.from_string(private_key_bytes, curve=ecdsa.SECP256k1)
    vk = sk.verifying_key
    
    # Menggunakan Compressed Public Key (Standar modern)
    point = vk.pubkey.point
    if point.y() % 2 == 0:
        prefix = b'\x02'
    else:
        prefix = b'\x03'
    
    public_key_bytes = prefix + point.x().to_bytes(32, 'big')

    # 3. SHA-256 pada Public Key
    sha256_bpk = hashlib.sha256(public_key_bytes).digest()

    # 4. RIPEMD-160 pada hasil SHA-256
    ripemd160 = hashlib.new('ripemd160')
    ripemd160.update(sha256_bpk)
    public_key_hash = ripemd160.digest()

    # 5. Tambahkan Network Byte Peercoin (0x37 untuk Mainnet)
    # 0x37 heksadesimal = 55 desimal. Ini menghasilkan awalan 'P' pada alamat
    network_byte = b'\x37'
    payload = network_byte + public_key_hash

    # 6. Hitung Checksum (Double SHA-256)
    first_sha = hashlib.sha256(payload).digest()
    second_sha = hashlib.sha256(first_sha).digest()
    checksum = second_sha[:4]

    # 7. Gabungkan Payload dan Checksum
    address_bytes = payload + checksum

    # 8. Encode ke Base58
    return base58_encode(address_bytes)

def get_bitcoin_address(private_key_hex):
    """
    Mengubah 64-char hex private key menjadi alamat Bitcoin (P2PKH).
    """
    # 1. Decode Private Key dari Hex ke Bytes
    try:
        private_key_bytes = binascii.unhexlify(private_key_hex)
    except binascii.Error:
        return "Error: Private key harus berupa string heksadesimal yang valid."

    # 2. Dapatkan Public Key menggunakan kurva secp256k1
    sk = ecdsa.SigningKey.from_string(private_key_bytes, curve=ecdsa.SECP256k1)
    vk = sk.verifying_key
    
    # Menggunakan Compressed Public Key (Standar modern)
    point = vk.pubkey.point
    if point.y() % 2 == 0:
        prefix = b'\x02'
    else:
        prefix = b'\x03'
    
    public_key_bytes = prefix + point.x().to_bytes(32, 'big')

    # 3. SHA-256 pada Public Key
    sha256_bpk = hashlib.sha256(public_key_bytes).digest()

    # 4. RIPEMD-160 pada hasil SHA-256
    ripemd160 = hashlib.new('ripemd160')
    ripemd160.update(sha256_bpk)
    public_key_hash = ripemd160.digest()

    # 5. Tambahkan Network Byte Bitcoin (0x00 untuk Mainnet)
    # 0x00 menghasilkan awalan '1' pada alamat
    network_byte = b'\x00'
    payload = network_byte + public_key_hash

    # 6. Hitung Checksum (Double SHA-256)
    first_sha = hashlib.sha256(payload).digest()
    second_sha = hashlib.sha256(first_sha).digest()
    checksum = second_sha[:4]

    # 7. Gabungkan Payload dan Checksum
    address_bytes = payload + checksum

    # 8. Encode ke Base58
    return base58_encode(address_bytes)

def convertbits(data, frombits, tobits, pad=True):
    """
    Fungsi bantu untuk konversi bit (digunakan di CashAddr).
    """
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret

def get_bch_address(private_key_hex):
    """
    Mengubah 64-char hex private key menjadi alamat Bitcoin Cash (CashAddr).
    """
    # 1. Decode Private Key
    try:
        private_key_bytes = binascii.unhexlify(private_key_hex)
    except binascii.Error:
        return "Error: Private key harus berupa string heksadesimal yang valid."

    # 2. Public Key
    sk = ecdsa.SigningKey.from_string(private_key_bytes, curve=ecdsa.SECP256k1)
    vk = sk.verifying_key
    point = vk.pubkey.point
    if point.y() % 2 == 0:
        prefix = b'\x02'
    else:
        prefix = b'\x03'
    public_key_bytes = prefix + point.x().to_bytes(32, 'big')

    # 3. SHA-256 & 4. RIPEMD-160
    sha256_bpk = hashlib.sha256(public_key_bytes).digest()
    ripemd160 = hashlib.new('ripemd160')
    ripemd160.update(sha256_bpk)
    public_key_hash = ripemd160.digest()

    # 5. CashAddr Encoding
    # Version Byte: bit 7=0, Type=0 (P2PKH), Size=0 (160 bits) -> 0x00
    version_byte = b'\x00'
    payload = version_byte + public_key_hash
    
    # Convert 8-bit bytes to 5-bit
    payload_5bit = convertbits(payload, 8, 5)
    
    # Calculate Checksum (Polymod)
    def polymod(values):
        c = 1
        for d in values:
            c0 = c >> 35
            c = ((c & 0x07ffffffff) << 5) ^ d
            if c0 & 0x01: c ^= 0x98f2bc8e61
            if c0 & 0x02: c ^= 0x79b76d99e2
            if c0 & 0x04: c ^= 0xf33e5fb3c4
            if c0 & 0x08: c ^= 0xae2eabe2a8
            if c0 & 0x10: c ^= 0x1e4f43e470
        return c ^ 1

    prefix_str = "bitcoincash"
    prefix_data = [ord(c) & 0x1f for c in prefix_str] + [0]
    checksum_data = prefix_data + payload_5bit + [0]*8
    c = polymod(checksum_data)
    checksum = [(c >> (5 * (7 - i))) & 0x1f for i in range(8)]
    
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    return prefix_str + ":" + "".join([charset[d] for d in payload_5bit + checksum])

def get_wif(private_key_hex, prefix_byte, compressed=True):
    """
    Mengubah 64-char hex private key menjadi WIF (Wallet Import Format).
    """
    try:
        private_key_bytes = binascii.unhexlify(private_key_hex)
    except binascii.Error:
        return "Error: Private key harus berupa string heksadesimal yang valid."

    # 1. Tambahkan Network Byte (Prefix)
    payload = prefix_byte + private_key_bytes
    
    # 2. Tambahkan Compression Flag (0x01) jika menggunakan compressed pubkey
    if compressed:
        payload += b'\x01'
        
    # 3. Hitung Checksum (Double SHA-256)
    first_sha = hashlib.sha256(payload).digest()
    second_sha = hashlib.sha256(first_sha).digest()
    checksum = second_sha[:4]
    
    # 4. Gabungkan Payload dan Checksum
    final_bytes = payload + checksum
    
    # 5. Encode ke Base58
    return base58_encode(final_bytes)

# --- Contoh Penggunaan ---
if __name__ == "__main__":
    # Masukkan 64 karakter hex private key Anda di sini
    # Contoh di bawah adalah key acak untuk demonstrasi
    my_private_key = "993dc501f5abcf289fb92e3b7041117d0a56eef006407b73a2a3ea2b7ea2a154"
    
    if len(my_private_key) != 64:
        print("Error: Private key harus tepat 64 karakter heksadesimal.")
    else:
        btc_address = get_bitcoin_address(my_private_key)
        ltc_address = get_litecoin_address(my_private_key)
        bch_address = get_bch_address(my_private_key)
        ppc_address = get_peercoin_address(my_private_key)
        
        # Generate WIF (Wallet Import Format)
        btc_wif = get_wif(my_private_key, b'\x80') # Bitcoin Mainnet: 0x80
        ltc_wif = get_wif(my_private_key, b'\xb0') # Litecoin Mainnet: 0xB0
        ppc_wif = get_wif(my_private_key, b'\xb7') # Peercoin Mainnet: 0xB7

        print(f"Private Key : {my_private_key}")
        print(f"BTC Address : {btc_address}")
        print(f"BTC WIF     : {btc_wif}")
        print(f"BCH Address : {bch_address}")
        print(f"LTC Address : {ltc_address}")
        print(f"LTC WIF     : {ltc_wif}")
        print(f"PPC Address : {ppc_address}")
        print(f"PPC WIF     : {ppc_wif}")
