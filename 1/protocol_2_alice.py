import socket
import argparse
import logging
import random
import json
import base64
from aes import aes_encrypt, aes_decrypt

def run(addr, port, msg):
    conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    conn.connect((addr, port))
    logging.info("Alice is connected to {}:{}".format(addr, port))

    smsg = {}
    smsg["opcode"] = 0
    smsg["type"] = "RSA"

    sjs = json.dumps(smsg)
    logging.debug(sjs)
    sbytes = sjs.encode("ascii")
    conn.send(sbytes)

    rbytes = conn.recv(1024)
    rjs = rbytes.decode("ascii")
    logging.debug(rjs)
    rmsg = json.loads(rjs)
    logging.debug("rmsg: {}".format(rmsg))

    n = rmsg["parameter"]["n"]
    e = rmsg["public"]
    logging.debug("n: {}, e: {}".format(n, e))

    key = random.randbytes(32)
    logging.debug("key: {}".format(key))

    klst = []
    cklst = []
    for m in key:
        c = m ** e % n
        klst.append(m)
        cklst.append(c)
    logging.debug("klst: {}".format(klst))
    logging.debug("cklst: {}".format(cklst))

    smsg = {}
    smsg["opcode"] = 2
    smsg["type"] = "RSA"
    smsg["encrypted_key"] = cklst
    logging.debug("smsg: {}".format(smsg))

    sjs = json.dumps(smsg)
    logging.debug(sjs)
    sbytes = sjs.encode("ascii")
    conn.send(sbytes)

    rbytes = conn.recv(1024)
    rjs = rbytes.decode()
    logging.debug(rjs)
    rmsg = json.loads(rjs)
    logging.debug("rmsg: {}".format(rmsg))

    opcode = rmsg["opcode"]
    otype = rmsg["type"]

    if opcode == 2 and otype == "AES":
        encrypted = base64.b64decode(rmsg["encryption"].encode())
        decrypted = aes_decrypt(key, encrypted)
        logging.info("[*] Decrypted: {}".format(decrypted))

        encrypted = aes_encrypt(key, msg)
        smsg = {}
        smsg["opcode"] = 2
        smsg["type"] = "AES"
        smsg["encryption"] = base64.b64encode(encrypted).decode()
        logging.debug("smsg: {}".format(smsg))

        sjs = json.dumps(smsg)
        logging.debug(sjs)
        sbytes = sjs.encode("ascii")

        conn.send(sbytes)

    conn.close()

def command_line_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("-a", "--addr", metavar="<bob's address>", help="Bob's address", type=str, required=True)
    parser.add_argument("-m", "--message", metavar="<message>", help="Message", type=str, required=True)
    parser.add_argument("-p", "--port", metavar="<bob's port>", help="Bob's port", type=int, required=True)
    parser.add_argument("-l", "--log", metavar="<log level (DEBUG/INFO/WARNING/ERROR/CRITICAL)>", help="Log level (DEBUG/INFO/WARNING/ERROR/CRITICAL)", type=str, default="INFO")
    args = parser.parse_args()
    return args

def main():
    args = command_line_args()
    log_level = args.log
    logging.basicConfig(level=log_level)

    run(args.addr, args.port, args.message)
    
if __name__ == "__main__":
    main()
