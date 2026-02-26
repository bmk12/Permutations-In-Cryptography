def permutations(bits, permutation_table):
    """Permute the bits according to the permutatble table"""
    return [bits[i - 1] for i in permutation_table]

bits = ["H", "E", "L", "L", "O"]

permutation_table = [4, 0, 1, 2, 3]

print(permutations(bits, permutation_table))
