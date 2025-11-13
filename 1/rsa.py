import math
import random
import logging
from etc import euclid, primality_check, get_prime_number

def get_multi_inverse(e, phi_n):
    for d in range(1, phi_n):
        if e * d % phi_n == 1:
            break
    return d

def get_rsa_keypair(p, q):
    phi_n = (p-1) * (q-1)
    n = p * q
    e = random.randint(2, phi_n)
    while euclid(e, phi_n) != 1:
        e = random.randint(2, phi_n)
    d = get_multi_inverse(e, phi_n)
    logging.debug("e: {}, d: {}, phi_n: {}".format(e, d, phi_n))
    return e, d

def generate_rsa_keypair():
    p = get_prime_number(400, 500)
    q = get_prime_number(400, 500)
    n = p * q 
    logging.debug("p: {}, q: {}, n: {}".format(p, q, n))
    pub, priv = get_rsa_keypair(p, q)
 
    return p, q, pub, priv

