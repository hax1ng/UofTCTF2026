#!/bin/bash
# Send inputs and trace realloc calls
{
    echo "99"  # target at idx 0
    for i in $(seq 100 226); do echo $i; done  # fill to size=127
    echo "500+99"  # trigger
    echo "quit"
} | ltrace -e realloc ./calc/chall 2>&1 | grep -E "(realloc|Result)" | head -30
