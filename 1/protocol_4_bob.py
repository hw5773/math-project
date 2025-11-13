import socket
import random
import threading
import argparse
import logging
import json
import base64
from rsa import generate_rsa_keypair
from aes import aes_encrypt, aes_decrypt
from dh import generate_dh_keypair, generate_dh_shared_secret

def protocol_1(sock):
    p, q, e, d = generate_rsa_keypair()
    
    smsg = {}
    smsg["opcode"] = 0
    smsg["type"] = "RSAKey"
    smsg["private"] = d
    smsg["public"] = e
    smsg["parameter"] = {}
    smsg["parameter"]["p"] = p
    smsg["parameter"]["q"] = q
    sjs = json.dumps(smsg)
    sbytes = sjs.encode("ascii")
    logging.debug("sbytes: {}".format(sbytes))

    sock.send(sbytes)

def protocol_2(sock, msg):
    p, q, e, d = generate_rsa_keypair()
    n = p * q
    smsg = {}
    smsg["opcode"] = 1
    smsg["type"] = "RSA"
    smsg["public"] = e
    smsg["parameter"] = {}
    smsg["parameter"]["n"] = n

    sjs = json.dumps(smsg)
    sbytes = sjs.encode("ascii")
    sock.send(sbytes)
    
    rbytes = sock.recv(1024)
    rjs = rbytes.decode("ascii")
    rmsg = json.loads(rjs)
    logging.debug("rmsg: {}".format(rmsg))

    opcode = rmsg["opcode"]
    otype = rmsg["type"]

    if opcode == 2 and otype == "RSA":
        cklst = rmsg["encrypted_key"]
        klst = []

        for c in cklst:
            m = c ** d % n
            klst.append(m)
        logging.debug("klst: {}".format(klst))

        key = b''
        for m in klst:
            key += int.to_bytes(m, 1, 'big')
        logging.debug("key: {}".format(key))

        encrypted = aes_encrypt(key, msg)     
        smsg = {}
        smsg["opcode"] = 2
        smsg["type"] = "AES"
        smsg["encryption"] = base64.b64encode(encrypted).decode()
        logging.debug("smsg: {}".format(smsg))

        sjs = json.dumps(smsg)
        sbytes = sjs.encode("ascii")

        sock.send(sbytes)

        rbytes = sock.recv(1024)
        rjs = rbytes.decode("ascii")
        rmsg = json.loads(rjs)
        logging.debug("rmsg: {}".format(rmsg))

        opcode = rmsg["opcode"]
        otype = rmsg["type"]

        if opcode == 2 and otype == "AES":
            encrypted = base64.b64decode(rmsg["encryption"].encode())
            decrypted = aes_decrypt(key, encrypted)
            logging.info("[*] Decrypted: {}".format(decrypted))

def protocol_3(sock, msg):
    p, g, b, g_b = generate_dh_keypair()
    smsg = {}
    smsg["opcode"] = 1
    smsg["type"] = "DH"
    smsg["public"] = g_b
    smsg["parameters"] = {}
    smsg["parameters"]["p"] = p
    smsg["parameters"]["g"] = g
    logging.debug("smsg: {}".format(smsg))

    sjs = json.dumps(smsg)
    sbytes = sjs.encode("ascii")

    sock.send(sbytes)

    rbytes = sock.recv(1024)
    rjs = rbytes.decode("ascii")
    rmsg = json.loads(rjs)
    logging.debug("rmsg: {}".format(rmsg))

    opcode = rmsg["opcode"]
    otype = rmsg["type"]

    if opcode == 1 and otype == "DH":
        g_a = rmsg["public"]
        g_ab = generate_dh_shared_secret(p, b, g_a)
        key = int.to_bytes(g_ab, 2, 'big') * 16
        encrypted = aes_encrypt(key, msg)
        smsg = {}
        smsg["opcode"] = 2
        smsg["type"] = "AES"
        smsg["encryption"] = base64.b64encode(encrypted).decode()
        logging.debug("smsg: {}".format(smsg))

        sjs = json.dumps(smsg)
        sbytes = sjs.encode("ascii")
        sock.send(sbytes)

        rbytes = sock.recv(1024)
        rjs = rbytes.decode("ascii")
        rmsg = json.loads(rjs)

        opcode = rmsg["opcode"]
        otype = rmsg["type"]

        if opcode == 2 and otype == "AES":
            encrypted = base64.b64decode(rmsg["encryption"].encode())
            decrypted = aes_decrypt(key, encrypted)
            logging.info("[*] Decrypted: {}".format(decrypted))

def protocol_4(sock, msg):
    coin = random.randint(1, 10)
    if coin <= 5:
        non_prime = True
        non_generator = False
    else:
        non_prime = False
        non_generator = True

    p, g, b, g_b = generate_dh_keypair(non_prime=non_prime, non_generator=non_generator)
    smsg = {}
    smsg["opcode"] = 1
    smsg["type"] = "DH"
    smsg["public"] = g_b
    smsg["parameters"] = {}
    smsg["parameters"]["p"] = p
    smsg["parameters"]["g"] = g
    logging.debug("smsg: {}".format(smsg))
   
    sjs = json.dumps(smsg)
    sbytes = sjs.encode("ascii")

    sock.send(sbytes)

    rbytes = sock.recv(1024)
    rjs = rbytes.decode("ascii")
    rmsg = json.loads(rjs)
    logging.debug("rmsg: {}".format(rmsg))
   
    opcode = rmsg["opcode"]

    if opcode == 3:
        err = rmsg["error"]
        logging.error(err)

def handler(sock, msg):
    random.seed(None)
    rbytes = sock.recv(1024)
    rjs = rbytes.decode("ascii")
    rmsg = json.loads(rjs)
    logging.debug("rmsg: {}".format(rmsg))

    opcode = rmsg.get("opcode", None)
    otype = rmsg.get("type", None)
    logging.debug("opcode: {}, otype: {}".format(opcode, otype))

    if opcode == None or otype == None:
        return None

    if opcode == 0:
        if otype == "RSAKey":
            protocol_1(sock)
        elif otype == "RSA":
            protocol_2(sock, msg)
        elif otype == "DH":
            protocol_4(sock, msg)

    sock.close()

def run(addr, port, msg):
    bob = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    bob.bind((addr, port))

    bob.listen(10)
    logging.info("[*] Bob is listening on {}:{}".format(addr, port))

    while True:
        conn, info = bob.accept()

        logging.info("[*] Bob accepts the connection from {}:{}".format(info[0], info[1]))

        conn_handle = threading.Thread(target=handler, args=(conn, msg,))
        conn_handle.start()

def command_line_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("-a", "--addr", metavar="<bob's IP address>", help="Bob's IP address", type=str, default="0.0.0.0")
    parser.add_argument("-p", "--port", metavar="<bob's open port>", help="Bob's port", type=int, required=True)
    parser.add_argument("-m", "--message", metavar="<bob's open port>", help="Bob's port", type=str, required=True)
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
