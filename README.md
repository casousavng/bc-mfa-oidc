# Blind Cognitive Multi-Factor Authentication (BC-MFA) under OpenID Connect

Research paper, LaTeX source, and reproducibility artifact developed for the course **Web and Mobile Systems Security** (*M.Sc. in Cybersecurity and Computer Systems Auditing*, Polytechnic Institute of Gaya — ISPGAYA, 2026/2027).

**Author:** Carlos André Sousa (`casousa@ispgaya.pt`)

## Overview

BC-MFA is a hardware-free, exception-based step-up authentication architecture designed for untrusted web and mobile public clients in strict **zero-secondary-device** settings (where neither hardware tokens nor personal smartphones/QR passkeys are available) exposed to unprivileged user-space infostealers, screen scrapers, keyloggers, and carrier-level SIM swapping. It combines:

- **$4 \times 4$ quadrant-balanced toroidal permutation matrices** ($d = L = 4$, $H_{\text{bal}} = 34.19\text{ bits}$ display entropy) with private quadrant anchoring and distinct non-zero offsets in $\mathbb{Z}_4 \times \mathbb{Z}_4 \setminus \{(0,0)\}$ ($\Omega = 32{,}760$; $17.0\text{-bit}$ secret space $|\mathcal{C}_0| = 131{,}040$; $7.41\text{-bit}$ exact single-round online guessing min-entropy over the $256$-string response space; two-round mode with the same secret yields only $\approx 11.7$ bits and consumes two units of the observation budget).
- **Passive behavioral anomaly telemetry** (cognitive hesitation, pointer/touch kinematics, short-input cadence) bound to the active challenge identifier (`cid`) via IdP-origin key $k_{\text{IdP}}$.
- **Standards-compliant OpenID Connect Core 1.0 public-client profile** integrating RFC 7636 PKCE, registered RFC 8176 `amr` claims (`mfa`, `kba`, `rba`, `swk`—separating Step-Up MFA from standalone 1FA kiosks under NIST SP 800-63B-4), and RFC 9449 DPoP access token binding ($k_{\text{DPoP}}$).

## Repository Structure

```text
.
├── main.tex                              # IEEEtran master LaTeX source
├── main.pdf                              # Compiled PDF (15 pages)
├── references.bib                        # 49 citations (30 review studies + 10 standards + 8 classics + PRISMA)
├── IEEEtran.cls                          # IEEE conference class
├── Proposta_TP2_Artigo_Cientifico_SSWM.md# Initial research paper proposal
├── sections/                             # Modular LaTeX sections (Abstract to Conclusion)
└── scripts/
    └── monte_carlo_intersection.py       # Reproducible Python 3 verification script (seed=2026/2027)
```

## Reproducing All Mathematical & Simulation Results

No third-party dependencies are required (Python 3 standard library only):

```bash
python3 scripts/monte_carlo_intersection.py
```

This deterministically reproduces (`seed = 2026` intersection / `seed = 2027` MAP forgery):
- **Eq. (1) & Exact Combinatorics:** Challenge matrix display entropies ($34.19\text{ bits}$ quadrant-balanced, $55.45\text{ bits}$ half-balanced, $41.76\text{ bits}$ unconstrained multiset, $82.72\text{ bits}$ i.i.d.), $17.00\text{-bit}$ secret space ($|\mathcal{C}_0| = 131{,}040$), exact blind online min-entropy ($7.41\text{ bits}$, $192/32{,}760 = 0.59\%$), exact closed-form $\mathbb{E}[|\mathcal{C}_1|] = 585.49$ ($\text{SD} = 165.39$) and its full distribution, the memorized one-time code baseline ($20.68\text{ bits}$), and per-account failure budgets $A_{\max} \in \{2, 4, 6, 10\}$.
- **Section V-B, Two-Round Mode:** exact optimal joint guessing when one secret answers two matrices ($500$ matrix pairs; mean $1/3{,}363$, $11.72\text{ bits}$).
- **Fig. 3:** Worked toroidal matrix evaluation (`R_t = "M37K"`).
- **Table III, Fig. 4 & Fig. 5:** 5,000-trial rational-adversary Monte Carlo intersection and next-session MAP forgery metrics (`Forge_1`, `Forge_2` with negative-feedback pruning, Algorithm 1) and exact 95% Wilson score confidence intervals.
- **Eq. (3):** Consecutive response divergence across $200{,}000$ pairs ($99.46\%$ fixed $\Sigma_{sub}$, $99.999\%$ resampled $\Sigma_{sub}$).
- **Section VI-C Microbenchmark:** Pure-Python $O(N)$ matrix synthesis and toroidal evaluation latency across $100{,}000$ ceremonies ($\approx 6\;\mu\text{s}$ per ceremony, single-threaded on Python 3.15.2 / Apple M1 `arm64` / macOS).

## Building the Paper

Using [Tectonic](https://tectonic-typesetting.github.io/) (XeTeX-based, reproducible TeX Gyre Times metrics):

```bash
tectonic main.tex
```

Or with standard `pdflatex` + `bibtex`:

```bash
pdflatex main.tex && bibtex main && pdflatex main.tex && pdflatex main.tex
```
