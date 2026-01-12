# My Pokemon Card is Fake - Writeup

**Category:** Forensics
**Points:** 500
**Solves:** 0 (at time of solve)

## Challenge Description

Han Shangyan bought what he thought was an authenticated, graded PRISTINE GEM MINT 10 prototype Charizard card from CGC for a "modest 6-7 figure sum." But something felt off. Our job was to uncover the secrets hidden in the scanned image of this card.

We needed to find:
1. The date and time (24-hour clock) the card label was printed
2. The printer's serial number

Flag format: `uoftctf{YYYY_MM_DD_HH:MM_SERIALNUM}`

## What Are We Looking For?

This challenge is about **Machine Identification Codes (MIC)** - also known as **printer tracking dots** or **yellow dots**.

Here's the deal: most color laser printers secretly embed tiny yellow dots on every page they print. These dots are nearly invisible to the naked eye but encode information like:
- When the document was printed
- The printer's serial number

This was originally implemented for law enforcement to track counterfeit currency, but it means every color laser printout has a hidden fingerprint. The EFF (Electronic Frontier Foundation) reverse-engineered the Xerox DocuColor pattern back in 2005.

## Step 1: Extract the Yellow Dots

The challenge gives us `Zard.jpg` - a high-resolution scan of the Pokemon card in its CGC case.

To find the yellow tracking dots, we need to isolate the yellow channel and enhance it. The dots are tiny and printed in a repeating pattern across the page. Tools like:
- Python with OpenCV/PIL
- GIMP or Photoshop (isolate yellow channel)
- The `deda` toolkit (specifically designed for this)

After processing, you'll see a grid pattern of dots that repeats across the printed surface.

## Step 2: Decode the Dot Matrix

The DocuColor pattern uses a 15-column by 8-row matrix. Each column encodes different information:

| Column | Purpose |
|--------|---------|
| 1 | Separator (empty) |
| 2 | Minutes |
| 3-4 | Not used in standard decoding |
| 5 | Hour |
| 6 | Day |
| 7 | Month |
| 8 | Year |
| 9-10 | Not typically used |
| 11-14 | Serial number |
| 15 | Usually parity (but not always!) |

Each row represents a bit value: 1, 2, 4, 8, 16, 32, 64 (rows 0-6), with row 7 being column parity.

To get a column's value, you sum up the row values where dots are present.

## Step 3: Our Decoded Values

After carefully mapping the dots to the grid, we got:

| Column | Value | Meaning |
|--------|-------|---------|
| 2 | 49 | Minutes |
| 5 | 21 | Hour |
| 6 | 06 | Day |
| 7 | 08 | Month |
| 8 | 24 | Year (2024) |
| 11 | 8 | Serial byte |
| 12 | 50 | Serial byte |
| 13 | 41 | Serial byte |
| 14 | 46 | Serial byte |
| 15 | 70 | Serial byte (the twist!) |

## Step 4: The Trick - Column 15

Here's where it got tricky. The standard EFF decoder treats column 15 as an "unknown" column, typically just parity data. But for this "fake prototype" card, **column 15 contains part of the serial number**.

The challenge title hints at this - the card is fake, and the encoding is non-standard.

## Step 5: Constructing the Flag

**Date/Time:**
- Year: 2024 (column 8 = 24, add 2000)
- Month: 08 (August)
- Day: 06
- Hour: 21
- Minutes: 49

**Serial Number:**
Reading columns 15, 14, 13, 12, 11 in order:
- 70 | 46 | 41 | 50 | 8 = **704641508**

Note: Column 11's value is 8, not 08 (no leading zero on the last byte).

## Flag

```
uoftctf{2024_08_06_21:49_704641508}
```

## Tools & Resources

- [EFF's DocuColor Tracking Dot Decoding Guide](https://w2.eff.org/Privacy/printers/docucolor/)
- [DEDA Toolkit](https://github.com/dfd-tud/deda) - Python tools for analyzing tracking dots
- The EFF's `docucolor.cgi` script (Python) for decoding the matrix

## Lessons Learned

1. **Printer tracking dots are real** - Every color laser printout potentially contains hidden metadata about when and where it was printed.

2. **Don't trust "standard" encodings** - The challenge used a non-standard encoding where column 15 was part of the serial number, not just parity.

3. **Read the hints** - "My Pokemon Card is Fake" and "prototype" suggested something unusual about the encoding.

4. **Forensics requires patience** - Isolating those yellow dots from a high-res scan and mapping them to the grid took careful image processing.

## The Real-World Connection

This challenge is based on real forensics techniques. The yellow tracking dots have been used in actual criminal investigations. In 2017, NSA leaker Reality Winner was partially identified because the tracking dots on a printed document she leaked revealed which printer was used.

So next time you print something on a color laser printer... just know it's leaving a fingerprint.

---

*Writeup by a CTF player who spent way too long staring at yellow dots*
