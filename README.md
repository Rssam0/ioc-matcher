# ioc-matcher

A python script that reads a threat intel list (indicators of compromise - bad IPs, domains, file hashes) and a log file, then reports every log line that mentions a known-bad indicator.

This is the basic shape of what a SOC does with threat feeds: someone hands you a list of "these are bad", and you go find out if any of them touched your systems.

## run it

```
python3 ioc_matcher.py iocs.txt sample.log
```

The ioc list format is just `type,value` per line. Comments start with #.

## the samples

Both files are made up by me. The IPs are RFC 5737 documentation ranges, the domains use .example TLDs, and the hash is invented. One indicator on purpose appears nowhere in the log (a threat list always has stuff you'll never see). `example-output.txt` is the real output - 6 matching lines, and the busiest indicator gets counted 3 times which is the one you'd investigate first.

## what I learned

- matching is the easy part; knowing what's worth putting on the list is the actual job
- substring matching bites you ("example.com" inside "notexample.com") so I added boundary checks
- one bad IP showing up in dns, firewall AND ssh logs at once tells a story

## limits

- plain substring-ish matching, no regex feeds, no stix/taxii or anything real-world
- doesn't dedupe or alert, just prints
- big logs would be slow, it checks every line against every indicator
