# MAT247 Solver v6
# Check the Frobenius endomorphism behavior

def long_to_bytes(n):
    if n == 0:
        return b'\x00'
    result = []
    while n:
        result.append(n & 0xff)
        n >>= 8
    return bytes(reversed(result))

p = 202184226278391025014930169562408816719
F = GF(p)

A_data = [
    [93236461031571994514321944202944533380, 149290374594137348155643110785586052428, 87885425388105434901611821466675655842, 201630265954893846719972849887081515048, 134984605532082862632100466791118910962, 91421716697239424147505169342981562145, 151743870910505873325552694082581341808, 6907765510091994792103355066236141911, 125303005736227590210927538054125303789, 148215471808515136247457645281509263885, 15784102923077969190680991081241028086, 60574709915271430724193539201054834838],
    [188884144704430971439852843440499987131, 189718425048086553935817759374181453498, 121512254829912939278832289344246375836, 29464297023667868726172853291143103149, 27154906746169793841228543660391094253, 39718330217137403865588337462536594529, 147045909360653829333226274557704692025, 82519570075848332871010720989990189256, 52848984630090489641619169446161478367, 117653224352408311265769927891568140519, 99347019674573640624462449628525602772, 99781183661107699864222095864944832419],
    [129044773839540712807147109700501379250, 188121067524752942188870861847200052615, 126963532796308972841784066811629663109, 26690077858560011094980098350399507736, 129267077306471579463757665909209709900, 202145748486056962015643581866781488122, 131411007899406130859809436127437208515, 185239521020881682187709008100131945906, 175992433382611568284177046749235329017, 116659098144318792705780055747063333812, 159385273705402772807103652404322927335, 59052924544719474225848594673849463164],
    [148020142145000490644168335923067693661, 187970637127815587284208562069025955275, 7095878221951601724341714914991013284, 136959414706069746268877867795767823893, 16652911952961573617630795873935833781, 161529407289790291633761758921651989173, 35046708722400477537548873293936733920, 71720871143348871614447120129111266710, 126224396622328541486781051458029521114, 173371859119772457995375367039500939818, 158238915852636214418589620190064605829, 163425403952646495416510518616841870717],
    [92378915584785974336332580226182114135, 72244894241550323324781465221299930260, 129157248211350545507515491402007679934, 195366122111164316282846652000874212959, 50677715402867040301468668029522502705, 136399716902620276816822012972329933828, 115610798470757691660512167889747418373, 201207196208634275427991962480655405566, 52907909783701438591731174977162118297, 164140142842686725471785120361456199708, 94856644558550213507356067797472735723, 98291511995910835016433778222238097074],
    [15300784725076187182335193785459511724, 35673629127010863924154636169598403849, 187645684746945894127179262368596441640, 51252050450854193853017360879240111471, 103354653246286847936507984609888273835, 81436801251663680608704446998126306103, 101683032699666529464982006028762303762, 84160222237877466431719810725493553158, 93049539729313406605658706464977713701, 3758512837678354726428910706515656867, 1053770752475429783503251701535897092, 178925475191654483508297577521070246844],
    [36954857482787776810101248812926409869, 189868686961422275672256540786907078410, 21705362706918686860324704335893803194, 96991308460684727834986161378858405289, 171898975080894213668401316085909906328, 60733344309131526686127652617702022682, 24459001914613186294647900846083008139, 113041846912048843599017145172291582595, 71568907880617549568028724547217625443, 158397528375585039921864150263898806614, 191476466126064750727182402219268620379, 168238393837150666798182001370889910240],
    [156356429541482211738802795191704090574, 178177696859967500434136965764725900707, 70582344686935932669754747382005644208, 52139981249083486367631546706591024479, 171623692032835404179044646003378120859, 108577245415251644453523340909422167166, 130138881928614512221782653822504280222, 193147829513335213359038965144206541749, 158642186502628473711686015471477255792, 126815539663798847299990118145102505877, 168832438516338264690876475221676619449, 38916259758385447131896304725252937617],
    [125486981022970348321828309304243768935, 136649435084413625334313110695307250023, 144070702051668742794913426997422811496, 109903535203934544454568178625935270941, 64641384572309927882278685885277567838, 59685605734702011985800246559490201388, 55882960922649996007329846563423432564, 177585941236527507168387457221127913621, 82332762183802439902351564622617502231, 169364805725305983167240041828403340670, 28466634069130462477140303132358491087, 188472213890674105275036546170618288572],
    [65949659306401270926575206937849098933, 42766382713442552368867500383009364557, 197235603157721431064301955032633112034, 163032838474866637795737536156571463347, 9654284404303465229485505260834480593, 142196672411043706272768904489491629876, 174997656665556860345510090983718914396, 109552307683070149216026560861077444592, 143053107309494140049084817612307285677, 105265405077985742969225115448499278198, 77145155193507525762726986759845378207, 92624212725527351553883074174355529562],
    [72525414926951708289322980458934544301, 22113642508583062154572661102851599711, 57174459601044730361054081944246054560, 4119527049851984490564324669388611495, 159636464113910058179161745833525487269, 194995768852602094626543380324176327353, 17054713015472793412242863714162982663, 168774780888378495991681783921738013737, 42911896141145263876423672795403301693, 110309759843339405296969691145109274665, 112593140708720038161288176613449012679, 161576023758793401014888842436109780086],
    [70402402191545650743173366189157060872, 152153753543011445257543539608491942592, 82483587008037994668783284523904638974, 2053254854218661236077303904307376412, 57184063768417379387519463398643077134, 175801385590759723368848540553101323959, 124744775698079991729916496416687434658, 19602330330424417634886192905847757326, 17122416538967859088508688835962913721, 115872608189711536456759996411692309602, 104405804817427134888818463239876972365, 143579455144595408589351577811236225269]
]

A = matrix(F, A_data)

def parse_matrices(filename):
    matrices = []
    with open(filename, 'r') as f:
        content = f.read()
    lines = content.strip().split('\n')
    current_row = []
    current_matrix = []
    for line in lines:
        line = line.strip().replace('[', '').replace(']', '').strip()
        if not line:
            continue
        try:
            val = int(line)
            current_row.append(val)
            if len(current_row) == 12:
                current_matrix.append(current_row)
                current_row = []
            if len(current_matrix) == 12:
                matrices.append(matrix(F, current_matrix))
                current_matrix = []
        except ValueError:
            continue
    return matrices

print("Parsing matrices...")
matrices = parse_matrices('output.txt')
print(f"Parsed {len(matrices)} matrices")

# Key insight: For M in F_{p^12}* viewed as matrices,
# the Frobenius map σ: M -> M^p gives M^p where entries are raised to p
# But for MATRIX, M^p means M*M*...*M (p times) which is different!

# For the FIELD element corresponding to M, σ(M) = M with entries^p
# Let's define the entry-wise Frobenius
def frobenius(M):
    """Apply Frobenius (entry-wise p-th power) to matrix"""
    return matrix(F, [[M[i,j]^p for j in range(12)] for i in range(12)])

# For a matrix that represents an element of F_{p^12}:
# The Galois conjugates are σ(M), σ^2(M), ..., σ^{11}(M)
# And σ^{12}(M) = M

# Key property: For M = A^k, σ(M) = σ(A)^k = (entry-wise A^p)^k... wait that's not right

# Let me think again. If M is a polynomial in A: M = sum c_i A^i
# Then σ(M) = sum c_i^p A^i (since A has entries in F_p, σ(A) = A)
# So σ(M) = (sum c_i A^i)^p = sum c_i^p A^i ... no wait, that's not right either

# Actually, σ should act on the FIELD element, not the matrix directly.
# The field F_{p^12} is represented as F_p[A]/(char_poly(A))
# An element is sum c_i * α^i where α is a root of char_poly
# σ maps α to α^p

# In terms of matrices: σ(sum c_i A^i) is the matrix for sum c_i α^{ip}
# This is NOT simply entry-wise Frobenius on M!

# OK let me try a completely different approach.
# The challenge says gen_commuting_matrix generates matrices that commute with A but are not powers.
# What if gen_commuting_matrix generates matrices of a SPECIFIC FORM?

# Common approaches to generate commuting matrices:
# 1. Random polynomial in A
# 2. A + random scalar * I (affine)
# 3. Random element from a specific subfield

# Let me check: Are the matrices' minimal polynomials of degree 12?
print("\nChecking minimal polynomial degrees...")
min_poly_degrees = []
for i, M in enumerate(matrices[:20]):
    min_poly = M.minimal_polynomial()
    min_poly_degrees.append(min_poly.degree())
    if i < 5:
        print(f"Matrix {i}: min poly degree = {min_poly.degree()}")

print(f"All min poly degrees in first 20: {set(min_poly_degrees)}")

# For A^k with k coprime to ord(A), min poly should be same as A's min poly (degree 12)
# For A^k with gcd(k, ord(A)) > 1, min poly degree might be smaller

# Check min poly of A
print(f"\nMin poly of A: degree = {A.minimal_polynomial().degree()}")
print(f"Char poly of A: degree = {A.characteristic_polynomial().degree()}")

# They should be equal since char poly is irreducible
print(f"Are they equal? {A.minimal_polynomial() == A.characteristic_polynomial()}")

# Now check: Do powers of A all have same min poly?
print("\nMin poly degrees of A^k for k=1..20:")
power_min_degrees = []
A_power = A
for k in range(1, 21):
    deg = A_power.minimal_polynomial().degree()
    power_min_degrees.append(deg)
    A_power = A_power * A

print(f"Degrees: {power_min_degrees}")
print(f"Unique degrees: {set(power_min_degrees)}")

# Final attempt: Check the NORM from F_{p^12} to F_p
# Norm(x) = x * x^p * x^{p^2} * ... * x^{p^{11}}
# For matrix M, Norm(M) = M * M^p * M^{p^2} * ... * M^{p^{11}}
# where M^{p^i} means M raised to p^i power (as matrix multiplication)

# For M in F_{p^12}*, Norm(M) is in F_p* (a scalar matrix)!

print("\nComputing field norms...")

# Compute M^(p^i) for i = 0, 1, ..., 11 and multiply them
def field_norm(M):
    """Compute the field norm from F_{p^12} to F_p"""
    result = M
    M_power = M
    for i in range(1, 12):
        M_power = M_power^p  # M^{p^i}
        result = result * M_power
    return result

# Actually M^{p^i} is expensive to compute. Let me use a simpler formula.
# Norm(M) = M^{(p^12-1)/(p-1)}

exponent = (p^12 - 1) // (p - 1)
print(f"Norm exponent: (p^12-1)/(p-1) = {exponent}")

# This is huge, can't compute directly. Let's think of another way.

# Alternative: det(M)^12 should relate to Norm in some way
# Actually det(M) = product of eigenvalues = Norm of eigenvalue (for cyclic case)

# Hmm, let me try yet another approach.
# Check if M^(p^6+1) is a scalar (i.e., in subfield F_{p^6})

# For M in F_{p^12}, M^{p^6} is the conjugate in the degree-2 extension F_{p^12}/F_{p^6}
# M * M^{p^6} = Norm_{F_{p^12}/F_{p^6}}(M) which is in F_{p^6}

print("\nChecking subfield norms...")

# Compute M^{p^6+1} = M * M^{p^6}
# If M is in F_{p^6} subset, then M^{p^6} = M, so M^{p^6+1} = M^2
# If M is not in F_{p^6}, then M^{p^6+1} is in F_{p^6} but not necessarily M^2

# For A^k, A^{k(p^6+1)} should have specific structure

# Let's just check if matrices have small order by testing small exponents
print("\nTesting if M^e = I for small e...")

# Test exponents that divide p^12 - 1
# p^12 - 1 = (p^6-1)(p^6+1) = (p^3-1)(p^3+1)(p^6+1) = ...

# Quick factorization of p-1 to get some divisors
print(f"p - 1 = {p - 1}")
print(f"p + 1 = {p + 1}")

# Check if p-1 or p+1 are smooth
small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31]
p_minus_1 = p - 1
for sp in small_primes:
    while p_minus_1 % sp == 0:
        p_minus_1 //= sp
        print(f"p-1 divisible by {sp}")

# Just try some specific exponents
test_exps = [2, 3, 6, 12, p-1, p+1]
print("\nTesting exponents on first matrix:")
M = matrices[0]
for e in test_exps[:4]:  # Skip huge ones
    M_e = M^e
    is_identity = (M_e == matrix.identity(F, 12))
    print(f"M^{e} = I? {is_identity}")

# Check if M^2 equals A^(2k) structure... hard to test

# Final idea: DIRECTLY compare with A^k for random small k
print("\nDirect comparison test:")
import random
random.seed(42)

# Generate 100 random small powers of A
small_k_powers = {}
for _ in range(1000):
    k = random.randint(1, 10000)
    A_k = A^k
    # Hash by first element
    key = A_k[0,0]
    if key not in small_k_powers:
        small_k_powers[key] = []
    small_k_powers[key].append((k, A_k))

print(f"Generated {len(small_k_powers)} unique first-element hashes")

# Now check matrices
matches = 0
for M in matrices:
    key = M[0,0]
    if key in small_k_powers:
        for k, A_k in small_k_powers[key]:
            if M == A_k:
                matches += 1
                break

print(f"Matrices matching small powers: {matches}/{len(matrices)}")
