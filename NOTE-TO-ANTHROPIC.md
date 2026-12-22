To: oss-scanner-questions@anthropic.com
Subject: the threat_model.md example vs what your ledger's maintainers actually do

Hi,

Independent dev, no affiliation. Not a vuln report and I don't need anything
back — just one thing I found in the CVD ledger that you might want before more
projects copy templates/threat_model.md.

Your README asks maintainers good questions about severity. One of them is "are
buffer overflows without demonstrated exploits capped at high?" — that's asking
about a ceiling, and conditioning it on whether an exploit was shown.

The template covers the same ground the other way round:

  any buffer overflow, use-after-free, or double free is high+ at a minimum. If
  the overflow is controlled and may lead to RCE then it should be critical. All
  DoS is medium.

That's a floor, it's unconditional, and the one conditional in it goes up. So
across the two docs a maintainer gets shown how to raise a memory-safety finding
and never how to lower one. The template is the file they copy.

What your ledger says they actually do (revision 45): 37 findings in those
classes carry both a Claude severity and a maintainer severity, across 16
projects. Maintainers put 26 of 37 below that floor — 21 medium, 5 low. Claude
put 5 of 37 below it. I first ran this in October on revision 35 and got 24 of
33 against 5 of 33. 31 of those 33 are still in the count, so that's the result
staying put, not a second independent sample.

It also splits hard by project. libreoffice/core rated all eleven of its
findings medium. wireshark and wolfssl are entirely below the floor too. The
kernel, FreeBSD, nginx, nss, dnsmasq and ImageMagick are at or above it, on one
or two findings each, and OpenSSL rated one critical. So there isn't one
convention to put in an example.

Suggestion, costs one edit: have the template ask the way the README already
does, or carry two contrasting conventions instead of one. Either gives
maintainers the downward conditional neither doc currently offers.

Where I could be wrong, before you have to go looking:

- n=37 and concentrated. Drop the two biggest contributors and it's 8 of 19
  below the floor, 42% instead of 70%. That's a real drop.
- It only exists where a maintainer gave a severity. Findings with a published
  advisory run about 0.44 bands hotter than the rest. Not a random sample.
- Your class names changed between revisions. The overflow classes I used in
  October are gone, so on revision 45 I count oob-write plus use-after-free.
  oob-write is a bit wider than "buffer overflow".
- Could partly be CVSS vs a rubric rather than real disagreement. Can't separate
  those from this data.
- An advisory severity isn't the same artefact as a threat-model severity. I'm
  treating one as evidence about the other, which is an assumption.
- If the floor is deliberate and you want it applied whatever maintainers do,
  then this is just the size of that gap.

Before any of this I checked ten figures from your page against the file, on
both revisions. All match, or I wouldn't be sending this. The severity ones I
recomputed from the raw pairs, the counts I compared with the file's own totals.
I wrote the analysis with Claude Code, which seems worth saying given who I'm
sending it to; every number came out of the raw file rather than a model's
summary, and two earlier drafts of this were wrong in ways that caught.

Code, both pinned snapshots, one command:

  https://github.com/dziuba0x/cvd-ledger-audit
  python3 -I src/template_check.py data/payload-r45.json

October write-up with charts (revision 35 numbers):
https://claude.ai/artifact/KL79qQTiV39xGiGXcHtB6B

Thanks for publishing the ledger as machine-readable JSON. Almost none of this
would be checkable otherwise.

Alan
