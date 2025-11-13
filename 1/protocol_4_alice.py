import socket
import argparse
import logging
import random
import json
import base64
from aes import aes_encrypt, aes_decrypt
from etc import primality_check
from dh import generator_check, generate_dh_keypair, generate_dh_shared_secret

def run(addr, port, msg):
    conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    conn.connect((addr, port))
    logging.info("Alice is connected to {}:{}".format(addr, port))

    smsg = {}
    smsg["opcode"] = 0
    smsg["type"] = "DH"

    sjs = json.dumps(smsg)
    logging.debug(sjs)
    sbytes = sjs.encode("ascii")
    conn.send(sbytes)

    rbytes = conn.recv(1024)
    rjs = rbytes.decode("ascii")
    logging.debug(rjs)
    rmsg = json.loads(rjs)
    #logging.debug("rmsg: {}".format(rmsg))

    opcode = rmsg["opcode"]
    otype = rmsg["type"]

    if opcode == 1 and otype == "DH":
        g_b = rmsg["public"]
        p = rmsg["parameter"]["p"]
        g = rmsg["parameter"]["g"]

        logging.debug("p: {}, g: {}, g_b".format(p, g, g_b))

        if primality_check(p):
            if generator_check(p, g):
                p, g, a, g_a = generate_dh_keypair(p, g)
                g_ab = generate_dh_shared_secret(p, a, g_b)
                key = int.to_bytes(g_ab, 2, 'big') * 16
                encrypted = aes_encrypt(key, msg)

                smsg = {}
                smsg["opcode"] = 1
                smsg["type"] = "DH"
                smsg["public"] = g_a
                logging.debug("smsg: {}".format(smsg))
                
                sjs = json.dumps(smsg)
                logging.debug(sjs)
                sbytes = sjs.encode("ascii")
                conn.send(sbytes)

                rbytes = conn.recv(1024)
                rjs = rbytes.decode("ascii")
                logging.debug(rjs)
                rmsg = json.loads(rjs)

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
            else:
                smsg = {}
                smsg["opcode"] = 3
                smsg["error"] = "incorrect generator"
                logging.debug("smsg: {}".format(smsg))

                sjs = json.dumps(smsg)
                logging.debug(sjs)
                sbytes = sjs.encode("ascii")

                conn.send(sbytes)
        else:
            smsg = {}
            smsg["opcode"] = 3
            smsg["error"] = "incorrect prime number"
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
