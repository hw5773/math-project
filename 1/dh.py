import random
import logging
from etc import get_prime_number, get_non_prime_number

def generator_check(p, g):
    ret = True
    val = g
    cnt = 1

    while val != 1:
        val *= g
        val %= p
        cnt += 1
        if cnt > p:
            break

    if cnt < p-1:
        ret = False

    logging.debug("p: {}, g: {}, cnt: {}".format(p, g, cnt))
    return ret

def get_generator(p):
    ret = random.randint(2, p-1)

    trash = set([])
    while not generator_check(p, ret):
        trash.add(ret)
        logging.debug("p: {}, len(trash): {}".format(p, len(trash)))
        if len(trash) > p / 10:
            break
        ret = random.randint(2, p-1)

    logging.debug("g: {}".format(ret))
    return ret

def get_non_generator(p):
    ret = random.randint(2, p-1)

    trash = set([])
    while generator_check(p, ret):
        trash.add(ret)
        logging.debug("p: {}, len(trash): {}".format(p, len(trash)))
        if len(trash) > p / 10:
            break
        ret = random.randint(2, p-1)

    logging.debug("g: {}".format(ret))
    return ret

def generate_dh_keypair(p=None, g=None, non_prime=False, non_generator=False):
    if not p:
        if not non_prime:
            p = get_prime_number(400, 500)
        else:
            p = get_non_prime_number(400, 500)
    if not g:
        if not non_generator:
            g = get_generator(p)
        else:
            g = get_non_generator(p)
    logging.debug("p: {}, g: {}".format(p, g))
    priv = random.randint(1, p-1)
    pub = (g ** priv) % p
    return p, g, priv, pub

def generate_dh_shared_secret(p, my_priv, peer_pub):
    return (peer_pub ** my_priv) % p

