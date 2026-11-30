<!-- PARA11AX-DOC-STANDARD: GER1E/PARA11AX v1 -->
# PARA11AX ThreatDex / FIELD DISPLAY STANDARD v1

WarGames-inspired operational typography, not a film prop reproduction. Design reference: https://www.hp9845.net/9845/software/screenart/wargames/ and https://mw.rat.bz/wgterm/.

- Primary envelope: ╔═╗ and ╚═╝. Section boxes: ┌─[ TITLE ]─┐ and └─┘. Box width follows the longest rendered line or heading. Wrap prose at 72 cells; expand for indivisible identifiers and source URLs. Never truncate hashes or silently break a source link.
- Use ░▒▓ sparingly in mastheads, █/░ only for measured proportions, and plain labels for states. No fabricated progress, classifications, or activity. Existing phosphor/white/muted/red palette remains. Horizontal scrolling is preferred to microtext. UTF-8 box drawing assumes single-width glyphs; emoji and ambiguous-width font fallback may vary.
- dex top malware [--1d|--7d], dex top tags, dex stats, dex malware NAME, dex top actors, dex actor NAME. Actor ranking is explicit Malpedia family-catalog associations, not actor prevalence. No transitive attribution.
- ThreatFox recent API uses first_seen, 1–7 days, returned dataset only; no claim of global completeness. https://threatfox.abuse.ch/api/
- Malpedia metadata endpoints: https://malpedia.caad.fkie.fraunhofer.de/usage/api. Respect source terms, permissions, and attribution. No malware samples or active operations.
- Fixed server-side URLs, authenticated gateway, bounded response sizes, 8-second upstream timeout, short-lived memory cache. No new credentials or dependencies.
- First active, last observed, and catalog update date are separate concepts. Unknown fields remain unknown. Family history uses a separate capped ThreatFox malwareinfo query (1,000 rows maximum). Source-defined actor UUID relationships, sponsorship, targeting, reported activity dates and explicit ATT&CK group references retain their source semantics. `dex attack G0007` (also S, C, T, M and DET identifiers) projects explicit relationships from the versioned Enterprise ATT&CK v20.1 STIX 2.1 release. No inherited attribution. Relationship displays are capped with totals; revoked/deprecated objects are excluded. Source: https://github.com/mitre-attack/attack-stix-data/blob/master/index.md. ATT&CK © 2026 The MITRE Corporation; license: https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt. Historical snapshots remain a separate implementation. `dex timeline` reports earliest returned UTC first-seen date per distinct typed IOC, never event counts. Duplicate family/IOC records extend date ranges without increasing prevalence; reported confidence is the mean of maximum source scores per family/IOC pair, not an independent probability. `dex attack-ics ID` and `dex attack-mobile ID` select independently cached v20.1 domain datasets. Domain absence does not establish absence across ATT&CK. MISP Galaxy, full exports and persistent history remain future work.

<p align="center"><sub>PΛRΛ11ΛX // PER ASPERA AD ASTRA</sub></p>

<p align="center"><img src="../assets/brand/para11ax-radar-lockup.svg" alt="PARA11AX" width="180"></p>
