import socket
import threading
import argparse
import logging
import random
import math
import json

def euclid(a, b):
    if a < b:
        return euclid(b, a)
    elif b == 0:
        return a
    else:
        return euclid(b, a % b)

def primality_check(n):
    ret = True
    if n < 2:
        ret = False
    else:
        upper = int(math.sqrt(n))
        for i in range(2, upper + 1):
            if n % i == 0:
                ret = False
                break
    return ret

def get_prime_number(minimum, maximum):
    ret = -1
    while not primality_check(ret):
        ret = random.randint(minimum, maximum)
    return ret

def get_multi_inverse(e, phi_n):
    for d in range(1, phi_n):
        if e * d % phi_n == 1:
            break
    return d

def generate_rsa_keypair(p, q):
    phi_n = (p-1) * (q-1)
    n = p * q
    e = random.randint(2, phi_n)
    while euclid(e, phi_n) != 1:
        e = random.randint(2, phi_n)
    d = get_multi_inverse(e, phi_n)
    logging.debug("e: {}, d: {}, phi_n: {}".format(e, d, phi_n))
    return e, d

def protocol_1(sock):
    p = get_prime_number(400, 500)
    q = get_prime_number(400, 500)
    n = p * q 
    logging.debug("p: {}, q: {}, n: {}".format(p, q, n))
    pub, priv = generate_rsa_keypair(p, q)
    
    smsg = {}
    smsg["opcode"] = 0
    smsg["type"] = "RSAKey"
    smsg["private"] = priv
    smsg["public"] = pub
    smsg["parameter"] = {}
    smsg["parameter"]["p"] = p
    smsg["parameter"]["q"] = q
    sjs = json.dumps(smsg)
    sbytes = sjs.encode("ascii")
    logging.debug("sbytes: {}".format(sbytes))

    sock.send(sbytes)

def handler(sock):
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
    sock.close()

def run(addr, port):
    bob = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    bob.bind((addr, port))

    bob.listen(10)
    logging.info("[*] Bob is listening on {}:{}".format(addr, port))

    while True:
        conn, info = bob.accept()

        logging.info("[*] Bob accepts the connection from {}:{}".format(info[0], info[1]))

        conn_handle = threading.Thread(target=handler, args=(conn,))
        conn_handle.start()

def command_line_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("-a", "--addr", metavar="<bob's IP address>", help="Bob's IP address", type=str, default="0.0.0.0")
    parser.add_argument("-p", "--port", metavar="<bob's open port>", help="Bob's port", type=int, required=True)
    parser.add_argument("-l", "--log", metavar="<log level (DEBUG/INFO/WARNING/ERROR/CRITICAL)>", help="Log level (DEBUG/INFO/WARNING/ERROR/CRITICAL)", type=str, default="INFO")
    args = parser.parse_args()
    return args

def main():
    args = command_line_args()
    log_level = args.log
    logging.basicConfig(level=log_level)

    run(args.addr, args.port)

if __name__ == "__main__":
    main()
