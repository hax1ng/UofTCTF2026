#!/bin/bash
# Trace brk/mmap to see heap growth
{
    echo "99"  # target at idx 0
    for i in $(seq 100 226); do echo $i; done  # fill to size=127
    echo "500+99"  # trigger
    echo "quit"
} | strace -e brk,mmap,munmap ./calc/chall 2>&1 | tail -20
