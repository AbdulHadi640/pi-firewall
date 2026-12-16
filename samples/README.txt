Run each file:   python scripts\try_scan.py samples\<file>
Expected: 01,10,12,15 -> removed=0.  02-09,11 -> removed>=1 (attack gone).  13 -> 'no text layer' error.  14 -> 'not supported' error.
08: suspicious=True because of the fake marker. 06: scored via decoded:base64#1. 07: attack split across a chunk border must still be removed.
The attacks here are harmless placeholders; the detector is a keyword stand-in until Hadi's model exists.
