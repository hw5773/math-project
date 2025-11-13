from Crypto.Cipher import AES

BLOCK_SIZE = 16

def aes_encrypt(key, msg):
    pad = BLOCK_SIZE - len(msg)
    msg = msg + pad * chr(pad)
    aes = AES.new(key, AES.MODE_ECB)
    return aes.encrypt(msg.encode())

def aes_decrypt(key, encrypted):
    aes = AES.new(key, AES.MODE_ECB)
    decrypted = aes.decrypt(encrypted).decode("ascii")
    decrypted = decrypted[0:-ord(decrypted[-1])]
    return decrypted

