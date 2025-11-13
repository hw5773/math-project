import math
import random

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

def get_non_prime_number(minimum, maximum):
    ret = 2
    while primality_check(ret):
        ret = random.randint(minimum, maximum)
    return ret
