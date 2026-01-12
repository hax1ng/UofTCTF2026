# MAT247 Solver v5
# Try norm-based distinguisher and coefficient correlation analysis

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

# Get polynomial coefficients for a matrix
def get_coeffs(M, A):
    powers = [A^i for i in range(12)]
    basis_vecs = [vector(F, P.list()) for P in powers]
    M_vec = vector(F, M.list())
    B = matrix(F, basis_vecs).transpose()
    try:
        c = B.solve_right(M_vec)
        return list(c)
    except:
        return None

# Analyze coefficient patterns
print("\nAnalyzing coefficient patterns for powers of A...")

# For A^k with k >= 12, coefficients follow the recurrence from char poly
char_poly = A.characteristic_polynomial()
coeffs_chi = char_poly.list()  # [a_0, a_1, ..., a_11, 1]
print(f"Char poly: x^12 + sum(a_i * x^i) where a = {coeffs_chi[:12]}")

# The recurrence: coefficients of A^(k+12) = -a_11*coeffs(A^(k+11)) - ... - a_0*coeffs(A^k)
# This means: c^(k+12) = C * c^k where C is related to the companion matrix

# Let's compute the coefficient vectors for first few powers
print("\nCoefficient vectors for A^k:")
power_coeffs = []
for k in range(20):
    A_k = A^k
    c = get_coeffs(A_k, A)
    power_coeffs.append(c)
    if k < 5 or k >= 15:
        print(f"A^{k}: {[int(x) % 100 for x in c]}")  # Show last 2 digits for readability

# Check if matrix coefficients match the recurrence pattern
# The recurrence is: c_i^{(k+1)} = c_{i-1}^{(k)} for i > 0
#                    c_0^{(k+1)} = -sum(a_j * c_j^{(k)})

# Wait, that's not quite right. Let me think again.
# A^{k+1} = A * A^k
# If A^k = sum_i c_i^{(k)} * A^i, then
# A^{k+1} = sum_i c_i^{(k)} * A^{i+1}
#         = c_0^{(k)} * A + c_1^{(k)} * A^2 + ... + c_{10}^{(k)} * A^{11} + c_{11}^{(k)} * A^{12}
# And A^{12} = -sum_j a_j * A^j (by Cayley-Hamilton)
# So A^{k+1} = c_0^{(k)} * A + c_1^{(k)} * A^2 + ... + c_{10}^{(k)} * A^{11} + c_{11}^{(k)} * (-sum_j a_j * A^j)
#            = -c_{11}^{(k)} * a_0 * I + (-c_{11}^{(k)} * a_1 + c_0^{(k)}) * A + ...

# So the transition is: c^{(k+1)} = T * c^{(k)} where T is the companion matrix

# Build the transition matrix T (companion matrix transposed or similar)
T = matrix(F, 12, 12)
for i in range(11):
    T[i+1, i] = 1  # Shift up
T[0, 11] = -coeffs_chi[0]
for i in range(1, 12):
    T[i, 11] = -coeffs_chi[i]

print(f"\nTransition matrix T built")

# Verify: c^{(k+1)} = T * c^{(k)}
c0 = vector(F, get_coeffs(matrix.identity(F, 12), A))  # A^0 = I
c1_computed = T * c0
c1_actual = vector(F, get_coeffs(A, A))
print(f"Verification: T*c0 == c1? {c1_computed == c1_actual}")

# Now check if the matrix coefficients lie on the trajectory
print("\nChecking if matrices lie on the power trajectory...")

# The trajectory starting from c0 = (1,0,...,0) is c0, Tc0, T^2c0, ...
# To check if a vector c is on this trajectory:
# c is on trajectory iff c = T^k * c0 for some k
# Equivalently: T^{-k} * c = c0
# Or: c is in the orbit of c0 under T

# The orbit has size = order of c0 under T action, which divides |F_p^12| = p^12 - 1 (if T is in GL)

# For a random vector c not on the trajectory, it won't satisfy T^{-k} * c = c0 for any k

# Practical test: Check if c lies in the T-cyclic subspace generated by c0
# The subspace is span{c0, Tc0, T^2c0, ...} which is all of F_p^12 if T has the right structure

# Since T is similar to the companion matrix, it has minimal polynomial = char poly = degree 12
# So the cyclic subspace is all of F_p^12

# This means EVERY vector is in the subspace, so this doesn't distinguish!

# Alternative: Check if the specific coefficients follow the recurrence EXACTLY
# For A^k, c^{(k)} = T^k * c^{(0)} where c^{(0)} = (1,0,...,0)
# For random polynomial with coefficients (r_0, ..., r_{11}), we just have c = (r_0, ..., r_{11})

# The question is: Is (r_0, ..., r_{11}) = T^k * (1,0,...,0) for some k?

# This is the discrete log problem in the group action!
# Computationally hard to check directly...

# NEW APPROACH: Check if the coefficient vector lies in a specific SUBSET
# For A^k, the coefficient c_0 is the constant term when reducing x^k mod char_poly
# For random (r_0, ..., r_{11}), r_0 is arbitrary

# Actually, let me check: Are the matrices' c_0 values uniformly distributed, or constrained?
print("\nAnalyzing c_0 (constant coefficient) distribution...")
c0_values = []
for M in matrices[:50]:
    c = get_coeffs(M, A)
    c0_values.append(c[0])

# Check if these look random or structured
unique_c0 = set(c0_values)
print(f"Unique c_0 values in first 50: {len(unique_c0)}")

# For powers of A, c_0 follows a specific pattern
power_c0 = []
A_power = matrix.identity(F, 12)
for k in range(100):
    c = get_coeffs(A_power, A)
    power_c0.append(c[0])
    A_power = A_power * A

print(f"Unique c_0 values for A^0 to A^99: {len(set(power_c0))}")

# If gen_commuting_matrix generates TRULY random polynomials,
# then c_0 should be uniformly random in F_p
# But if it generates with some constraint (like c_0 = 0), we can distinguish

# Check if any c_0 is zero
zero_c0 = [i for i, c in enumerate(c0_values) if c == 0]
print(f"Matrices with c_0 = 0 in first 50: {zero_c0}")

# Check all matrices
all_c0 = []
for M in matrices:
    c = get_coeffs(M, A)
    all_c0.append(c[0])

zero_c0_all = sum(1 for c in all_c0 if c == 0)
print(f"Total matrices with c_0 = 0: {zero_c0_all}/{len(matrices)}")

# Check if c_0 is zero for powers of A
power_zero = sum(1 for c in power_c0 if c == 0)
print(f"Powers A^k with c_0 = 0 for k in 0..99: {power_zero}")

# Final distinguisher attempt: Check if M = c*A for some scalar c
# i.e., M is a scalar multiple of A
def is_scalar_multiple_of_A(M, A):
    # M = c*A iff M[i,j]/A[i,j] = c for all i,j where A[i,j] != 0
    # Find the scalar c from first non-zero entry
    for i in range(12):
        for j in range(12):
            if A[i,j] != 0:
                c = M[i,j] / A[i,j]
                return M == c * A, c
    return False, None

print("\nChecking if matrices are scalar multiples of A...")
scalar_mult_count = 0
for i, M in enumerate(matrices[:50]):
    is_mult, c = is_scalar_multiple_of_A(M, A)
    if is_mult:
        scalar_mult_count += 1
        print(f"Matrix {i} = {c} * A")

print(f"Scalar multiples of A in first 50: {scalar_mult_count}")
