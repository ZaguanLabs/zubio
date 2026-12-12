# Retiring PHP execution on verified static-only sites

The Apache migration profile can explicitly select
`[sites.files] php_policy='zubio_retired_static_php_v1'` for a site whose owner
has approved static-only operation after verifying its application inventory.
The profile's existing source fingerprint binds that decision to the captured
configuration. Omission preserves previous conversion and report behavior.

This is authorization to retire execution, not a directory scanner or an
assertion that the compiler has verified PHP absence. Before selecting sites,
operators must record a complete, stable inventory against the exact document
root and source fingerprint, test the active source handler patterns, account
for PHP source extensions, and reject incomplete walks or unresolved links.
Revalidate before cutover. PHP applications retain native PHP-FPM mappings;
future PHP on an explicitly static-only site needs an explicit mapping.

The first subset accepts 1..32 complete ordinary global/vhost sections matching
this exact, escaped template:

```apache
<FilesMatch \.(php|phar)$>
    SetHandler "proxy:unix:/absolute/normal/fpm.sock|fcgi://localhost"
</FilesMatch>
```

The localhost authority may have a trailing slash. The existing finite handler
validator requires exactly one literal Unix-FPM handler and no extra children.
Other patterns, handler types, socket expressions, nested contexts, mixed PHP
deployments and namespace aliases retain their gates. Source and target roots
must be the same normal absolute path. No socket is opened by the proof.

The selected source sections stay active in provenance and map to the native
static handlers, whose PHP source denial is mandatory. They are deliberately
retired execution, rather than inactive source configuration. Plain lowercase
PHP/PHAR index choices are removed after validating that they contain no path,
query, fragment, escape or control syntax. Absolute indexes, internal redirects,
other script families and unknown index semantics remain blocked. A site with
only retired index choices has no generated directory index.

No interpreter, PHP pool, package alias, runtime compatibility switch or new
dependency is introduced. Other directory, access-file, authentication, MIME,
filter, rewrite, URL and transport policies still need independent conversion.
Complete restrictive access snapshots and the finite VCS directory-denial proof
can compose without bypassing their validation. Native case-insensitive source
denials and bounded built-in errors remain stricter than Apache's case-sensitive
handler template. Bodies and execution behavior intentionally differ for
requests that would have selected PHP.

Tests cover explicit policy selection, source preservation and active mapping,
unknown handlers/children/patterns, relocation and mixed PHP rejection, index
syntax and composition with complete restrictive access snapshots. Native
fixtures introduce script files after retirement and prove they are denied
without contacting FPM, while ordinary static content and the retained HTML
index keep working. An optional Apache comparator proves its corresponding
handler still dispatches those files; this records the intended retirement.
Apache is only a development comparator, not an installation dependency.

The optional `zubio_retired_static_php_v2` contract additionally accepts exact
`\.php$` and `\.(php|phtml)$` sections and removes plain lowercase `.phtml`
index choices. It can qualify an opening-tag comment only from private parsed
source facts: at most 256 ASCII bytes, no escapes, variables or angle delimiters,
and no closing-tag annotation. Complete single Unix-FPM handlers, unchanged
roots, explicit operator verification of PHP absence and all other gates remain
mandatory. The inspector still reports `R_APACHE_SECTION_SUFFIX`; no public
discovery rule or fingerprint is relaxed and comment contents are not exported.
The earlier v1 contract and proxy PHP-inactivity subset remain unchanged.

Parser, migration and real-Apache regressions distinguish opening comments from
closing/continued/nonliteral annotations, keep unknown children and patterns
blocked, preserve index/source provenance and verify future PHP/PHTML source
denial without FPM contact. The source comparator demonstrates that its original
annotated handler really dispatches PHP/PHTML, rather than assuming the comment
makes that handler inactive.

The v2 contract also accepts a complete single `SetHandler None` override in the
same finite PHP sections. This is an explicit adoption of native source denial:
Apache can serve PHP/PHTML source bytes after clearing the inherited handler,
while Zubio rejects them, including files added later. Other handler names,
additional children and incomplete sections remain blocked. Source comparison
coverage distinguishes this disclosure control from ordinary FPM dispatch and
keeps the PHAR handler positive control active.
