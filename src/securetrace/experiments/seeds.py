"""Map approved seeds to structural positions, including both range boundaries.

Replacement seeds preserve all position residues. Structural repetitions cover
positions; they do not estimate a probability of detecting arbitrary attacks.
"""

STRUCTURAL_CASES = ('T1','T2','T3','T4','T5','T6','T7','T11a','T11b','T12','T13')


def run_seed(family, case, repetition):
    if family not in (1,2,3) or type(case) is not int or not 1 <= case <= 13:
        raise ValueError('Invalid seed family/case')
    if type(repetition) is not int or not 0 <= repetition < 100:
        raise ValueError('Repetition must be in 0..99')
    return 20_000_000 + 100_000*family + 1_000*case + repetition


def positions(seed):
    if type(seed) is not int or seed < 0:
        raise ValueError('Seed must be a nonnegative integer')
    i, a, q = 1+seed % 16, 1+seed % 14, seed % 32
    return {'i': i, 't3_from': a, 't3_to': a+2, 't4_pair': [i, i+1 if i<16 else 15],
            't5_q': q, 't5_keep_rows': 0 if q==0 else 31 if q==1 else q-1}


def replacement_seed(original, used):
    positions(original)
    candidate = 100_000_000 + (original-100_000_000) % 224
    while candidate in used:
        candidate += 224
    return candidate
