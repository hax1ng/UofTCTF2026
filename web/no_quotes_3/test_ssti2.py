#!/usr/bin/env python3
"""Find sources for the 'b' character in Jinja2 without quotes"""
from flask import Flask, render_template_string

app = Flask(__name__)

# Test various objects to find 'b' character
test_sources = """
lipsum = {{lipsum|string}}
range_type = {{range|string}}
dict_type = {{dict|string}}
list_type = {{list|string}}
tuple_type = {{tuple|string}}
str_type = {{str|string}}
cycler_type = {{cycler|string}}
joiner_type = {{joiner|string}}
namespace_type = {{namespace|string}}

Testing lipsum() output:
{{lipsum(n=1)}}

config:
{{config|string}}
"""

with app.app_context():
    result = render_template_string(test_sources)
    print(result)

    # Find 'b' in various strings
    print("\n=== Searching for 'b' ===")

    # Test lipsum generated text
    test = "{% set text = lipsum(n=1) %}{% for i in range(200) %}{% if text[i] == 'b' %}Found b at index {{i}}: {{text[i]}}{% endif %}{% endfor %}"
    try:
        result = render_template_string(test)
        print(f"lipsum text: {result}")
    except:
        pass

    # Actually, lipsum uses 'b' - let me check specific indices
    test2 = "{% set t = lipsum(n=1) %}First 100 chars: {{t[:100]}}"
    result2 = render_template_string(test2)
    print(result2)

    # Check if we can get 'b' from a word in lipsum
    # "laboris" contains 'b'
    test3 = "{% set t = lipsum(n=1, html=false) %}t={{t[:500]}}"
    result3 = render_template_string(test3)
    print(f"\nlipsum output:\n{result3}")

# Let's check specific character positions in common strings
print("\n=== Character positions ===")

checks = [
    ("lipsum(n=1,html=false)", "lipsum(n=1,html=false)"),
    ("cycler(1,2)", "cycler(1,2)|string"),
]

# Check the cycler __class__ base
print("\n=== Looking for 'b' in class hierarchy ===")
test4 = """
cycler_class = {{cycler.__class__}}
cycler_module = {{cycler.__module__}}
"""
with app.app_context():
    result4 = render_template_string(test4)
    print(result4)

# The key insight: we can use the hex representation of objects
# Objects have addresses like 0x7f12ab34cd which contain a-f
# We can extract 'b' from there, but it's not reliable position

# Better approach: use ().__class__.__base__.__subclasses__() to find classes with 'b'
print("\n=== Checking subclasses ===")
test5 = """
{%set x=().__class__.__base__.__subclasses__()%}
Number of subclasses: {{x|length}}
First 10: {{x[:10]}}
"""
with app.app_context():
    result5 = render_template_string(test5)
    print(result5)

# Actually, for Jinja2 without quotes, we need attr filter
# Let's try to build things differently
print("\n=== Alternative approach: using __doc__ strings ===")
test6 = """
{%set p=lipsum|string%}
{%set doc=lipsum|attr(p[18]~p[18]~p[8]~p[7]~p[4]~p[18]~p[18])%}
doc={{doc[:200] if doc else 'None'}}
"""
# This tries to get lipsum.__doc__ using _noc__ ... wait that's wrong

# Let me check what __doc__ might contain
test7 = "lipsum.__doc__ = {{lipsum.__doc__[:200] if lipsum.__doc__ else 'None'}}"
with app.app_context():
    result7 = render_template_string(test7)
    print(result7)
