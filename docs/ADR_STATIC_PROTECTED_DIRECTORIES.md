# Static VCS directory denials

A literal static root can opt into
`[sites.files] protected_directory_policy='zubio_static_protected_directories_v1'`
when the Apache source contains this exact ordinary global/vhost template:

```apache
<DirectoryMatch "/\.(git|svn|hg)(/|$)">
    Require all denied
    AuthMerging Off
</DirectoryMatch>
```

AuthMerging Off is optional. Each of 1..32 sections requires exactly one explicit
Require all denied and no other children, except independently resolved module
or directive observation metadata. Unknown regexes, grants, merging modes,
nested sections, expressions and extra children fail the whole proof.

This maps a finite source denial to Zubio's existing mandatory protected-resource
admission. No regex engine, configuration directive interpreter, extra route or
Apache/nginx dependency is introduced into the runtime. Source sections remain
active in provenance for exact selected owners, with generated pointers to the
native site container; they are not described as inactive filesystem policy.
Source files and source fingerprints stay unchanged. Omission preserves existing
migration report/output behavior.

The source document root and target root must be the same normal absolute path.
Neither may contain a .git, .svn or .hg component, compared without ASCII case.
A VCS directory in the physical root could make Apache deny every request even
though the public URL contains no dot component. Public-URL guards cannot
approximate that case. Aliases, relocated roots and mixed PHP conversion are
outside this first subset. Restrictive access-file snapshots may compose only
through the separate complete `zubio_access_restrictive_v1` contract; missing
coverage, widening grants and unknown access-file policy retain their gates. Native root preflight and no-follow
opens remain mandatory. Other source handlers, options, authorization, filters,
rewrites and transport policy retain independent gates.

Native admission is deliberately stricter: it runs before filesystem dispatch,
is case-insensitive and covers all disallowed dot resources, including missing
paths and .github directories. It returns bounded built-in errors. Apache's
physical regex is case-sensitive and only identifies the three listed VCS names;
its generated body/filter metadata may differ. The contract records these
existing native hardening choices, rather than claiming complete equivalence.

Qualified sections are removed only from the selected static planning view.
Disabled-CGI conversion then receives that view, while unrelated directory walks
and handlers remain blocking. This ordering allows the two independent proofs
to compose without ignoring DirectoryMatch generally or installing CGI support.

Regression coverage binds global/vhost sections to original source IDs, active
mapping and real native containers; rejects grants, duplicate requirements,
unknown children and changed/VCS roots; and checks CGI composition without
waiving other handlers. Native fixtures test VCS denials and public neighbors.
An optional real Apache fixture compares the matching denials and explicitly
asserts the stricter native case/dot-directory behavior. These source-server
fixtures are development dependencies only.
