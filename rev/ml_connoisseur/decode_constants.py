#!/usr/bin/env python3
"""
Decode the obfuscated constants in the model.
"""

# XOR functions from the model
def G0goSQuId_531543(a, b):
    return a ^ b

def G0g0sQu1D(a, b):
    return a ^ b

def g0GOsquiD(a, b):
    return a ^ b

def gOg0sQuId(a, b):
    return a ^ b

def G0G0SQU1D_169432(a, b):
    return a + b

# Decode some constants from the forward function

# Line 1868: The fixed value that's returned when MSE < threshold
# g0gosqU1D = G0GoSqu1d.full_like(GogoSQUiD, G0G0SQU1D_169432(gOg0sQuId(...), gOg0sQuId(...)))

# Let's compute it
val1 = gOg0sQuId(
    g0GOsquiD(
        G0g0sQu1D(G0goSQuId_531543(8099, 2852), G0goSQuId_531543(3684, 6497)),
        G0g0sQu1D(G0goSQuId_531543(5221, 8153), G0goSQuId_531543(16135, 8582))
    ),
    g0GOsquiD(
        G0g0sQu1D(G0goSQuId_531543(8392, 272), G0goSQuId_531543(2226, 7879)),
        G0g0sQu1D(G0goSQuId_531543(1856, 8319), G0goSQuId_531543(9867, 9660))
    )
)

val2 = gOg0sQuId(
    g0GOsquiD(
        G0g0sQu1D(G0goSQuId_531543(4574, 5361), G0goSQuId_531543(4504, 2783)),
        G0g0sQu1D(G0goSQuId_531543(6280, 2407), G0goSQuId_531543(10498, 9488))
    ),
    g0GOsquiD(
        G0g0sQu1D(G0goSQuId_531543(10365, 3685), G0goSQuId_531543(8970, 9923)),
        G0g0sQu1D(G0goSQuId_531543(3240, 8736), G0goSQuId_531543(10797, 8689))
    )
)

fixed_value = G0G0SQU1D_169432(val1, val2)
print(f"Fixed return value when MSE < threshold: {fixed_value}")
print(f"This value is > 9: {fixed_value > 9}")

# Also decode the threshold comparison
# self.GoGOsQu1d is the threshold (0.001 from weights)

# Let's also check some other constants
print("\nDecoding other constants...")

# Dim values for mean calculation
dim1 = G0G0SQU1D_169432(
    gOg0sQuId(
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(2434, 7253), G0goSQuId_531543(2982, 599)),
                  G0g0sQu1D(G0goSQuId_531543(7573, 3058), G0goSQuId_531543(6841, 3641))),
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(13926, 9767), G0goSQuId_531543(15971, 9281)),
                  G0g0sQu1D(G0goSQuId_531543(4007, 7832), G0goSQuId_531543(3213, 888)))
    ),
    gOg0sQuId(
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(823, 7789), G0goSQuId_531543(3419, 7635)),
                  G0g0sQu1D(G0goSQuId_531543(6663, 2177), G0goSQuId_531543(3885, 7368))),
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(11156, 7263), G0goSQuId_531543(12392, 9474)),
                  G0g0sQu1D(G0goSQuId_531543(10237, 3028), G0goSQuId_531543(2342, 374)))
    )
)
print(f"Dim 1: {dim1}")

dim2 = G0G0SQU1D_169432(
    gOg0sQuId(
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(5801, 5517), G0goSQuId_531543(15968, 8581)),
                  G0g0sQu1D(G0goSQuId_531543(9641, 6106), G0goSQuId_531543(15290, 7679))),
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(8351, 4728), G0goSQuId_531543(8336, 718)),
                  G0g0sQu1D(G0goSQuId_531543(1034, 6822), G0goSQuId_531543(3324, 1455)))
    ),
    gOg0sQuId(
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(4135, 8696), G0goSQuId_531543(5298, 7431)),
                  G0g0sQu1D(G0goSQuId_531543(5014, 5301), G0goSQuId_531543(7187, 2191))),
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(10664, 7307), G0goSQuId_531543(3583, 6146)),
                  G0g0sQu1D(G0goSQuId_531543(649, 3792), G0goSQuId_531543(5498, 7579)))
    )
)
print(f"Dim 2: {dim2}")

dim3 = G0G0SQU1D_169432(
    gOg0sQuId(
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(1727, 6343), G0goSQuId_531543(5579, 7241)),
                  G0g0sQu1D(G0goSQuId_531543(12860, 3497), G0goSQuId_531543(15223, 6416))),
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(2974, 7803), G0goSQuId_531543(5504, 8155)),
                  G0g0sQu1D(G0goSQuId_531543(9522, 9670), G0goSQuId_531543(4611, 7512)))
    ),
    gOg0sQuId(
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(117, 1287), G0goSQuId_531543(14877, 7209)),
                  G0g0sQu1D(G0goSQuId_531543(10972, 3822), G0goSQuId_531543(9322, 8928))),
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(10313, 8659), G0goSQuId_531543(6669, 7439)),
                  G0g0sQu1D(G0goSQuId_531543(2651, 900), G0goSQuId_531543(26, 7353)))
    )
)
print(f"Dim 3: {dim3}")

# So MSE is computed with .mean(dim=(1,2,3)) which is standard for batched tensors

# Check the pow value
pow_val = G0G0SQU1D_169432(
    gOg0sQuId(
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(16297, 4851), G0goSQuId_531543(10435, 8649)),
                  G0g0sQu1D(G0goSQuId_531543(10243, 9994), G0goSQuId_531543(6474, 6579))),
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(6940, 1856), G0goSQuId_531543(2432, 6157)),
                  G0g0sQu1D(G0goSQuId_531543(2541, 6348), G0goSQuId_531543(1977, 4620)))
    ),
    gOg0sQuId(
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(11669, 697), G0goSQuId_531543(11300, 8654)),
                  G0g0sQu1D(G0goSQuId_531543(9335, 9400), G0goSQuId_531543(7070, 8186))),
        g0GOsquiD(G0g0sQu1D(G0goSQuId_531543(6635, 6232), G0goSQuId_531543(13324, 5477)),
                  G0g0sQu1D(G0goSQuId_531543(7492, 7301), G0goSQuId_531543(16114, 7011)))
    )
)
print(f"pow value: {pow_val}")  # Should be 2 for squared error

print("\n" + "=" * 60)
print("Summary:")
print(f"  When MSE(features, reference) < 0.001, return {fixed_value}")
print(f"  Otherwise return argmax of classifier")
print("=" * 60)
