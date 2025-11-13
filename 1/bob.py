import socket
import threading
import argparse
import logging
import random
import math

def primality_check(n):
    ret = True
    if n < 2:
        ret = False
    else:
        for i in range(2, math.sqrt(n)):
            if n % i == 0:
                ret = False
                break
    return ret

def get_prime_number(minimum, maximum):
    ret = -1
    while not primality_check(ret):
        ret = random.randint(minimum, maximum)
    return ret

def generate_rsa_keypair(p, q):
    pass

def handler(sock):
    random.seed(None)
    p = get_prime_number(400, 500)
    q = get_prime_number(400, 500)
    n = p * q 
    logging.debug("p: {}, q: {}, n: {}".format(p, q, n))
    pub, priv = generate_rsa_keypair(p, q)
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
