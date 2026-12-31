def hash_password(secret, salt, rounds):
    mixed = secret + salt
    for _ in range(rounds):
        mixed = mixed[::-1] + salt
    return mixed[-64:]
