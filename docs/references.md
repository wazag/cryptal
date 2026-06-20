# Secret References

Secret values can embed references to other secrets in the same project using
the `${...}` syntax. References are expanded **on demand** — the stored value
always keeps the literal `${...}` text; expansion only happens when you pass
`expand=true` to the API, `--expand` to the CLI, or `expand=True` to the
Python SDK.

## Grammar

A reference is `${SPEC}` where `SPEC` (whitespace-trimmed) identifies a target
secret within the **same project**:

| Syntax | Resolves to |
|---|---|
| `${NAME}` | Current env, **same folder** as the referencing secret, name `NAME` |
| `${/a/b/NAME}` | Current env, absolute folder `/a/b`, name `NAME` |
| `${env:NAME}` | Environment `env`, same folder, name `NAME` |
| `${env:/a/b/NAME}` | Environment `env`, absolute folder `/a/b`, name `NAME` |

`NAME` must match `[A-Za-z_][A-Za-z0-9_.-]*`; environment slugs must match
`[a-z0-9-]+`.

**Nesting** — references can point to secrets that themselves contain references;
the expander recurses up to a depth of **32**.

## Escaping

To include a literal `${...}` in a value (no expansion), double the leading `$`:

```
$${NAME}  →  ${NAME}   (literal, no expansion)
```

Any `${...}` that does not parse as a valid reference (e.g. `${not valid ref!}`)
is left **as-is** — cryptal never unexpectedly mangles values.

## Errors

| Condition | Behaviour |
|---|---|
| Reference target does not exist | Error: `unresolved reference ${...}` |
| Cycle detected (`A → B → A`) | Error: cycle detected |
| Nesting depth exceeds 32 | Error: max expansion depth exceeded |

## Opt-in

Expansion is **always opt-in** and never changes stored values:

```bash
# Raw stored value (with ${...} literal)
cryptal secrets get URL

# Expanded value
cryptal secrets get URL --expand
```

## Same-project rule

References **always resolve within the same project**. Cross-project references
are not supported.

## Composition with `--imports` / `resolve`

Expansion resolves references against **shared** secrets (the un-shadowed
values). Combining expansion with personal-secret overrides or import
resolution is deferred (see issue #39); use `expand=True` alone for
reference expansion.

## Examples

Store a base value and reference it:

```bash
cryptal secrets set HOST "db.internal"
cryptal secrets set URL "postgres://${HOST}/app"

cryptal secrets get URL --expand
# → postgres://db.internal/app
```

Absolute path reference:

```bash
cryptal -p myapp -e dev secrets set --path /infra HOST "db.internal"
cryptal -p myapp -e dev secrets set --path / DB_URL "postgres://${/infra/HOST}/app"
cryptal -p myapp -e dev secrets get DB_URL --expand
# → postgres://db.internal/app
```

Cross-environment reference:

```bash
# In env "dev", reference a value from "staging"
cryptal secrets set SHARED_KEY "${staging:SHARED_KEY}"
cryptal secrets get SHARED_KEY --expand
# → (value of SHARED_KEY in the staging environment)
```

Inject expanded values into a subprocess:

```bash
cryptal run --expand -- node app.js
```

Export expanded values:

```bash
cryptal export --expand --format dotenv > .env
```

## Python SDK

```python
import cryptal

c = cryptal.Client()

# Store a reference
c.secrets.put("myapp", "prod", path="/", name="HOST", value="db.internal")
c.secrets.put("myapp", "prod", path="/", name="DB_URL", value="postgres://${HOST}/app")

# Get the expanded value
secret = c.secrets.get("myapp", "prod", path="/", name="DB_URL", expand=True)
print(secret["value"])  # → postgres://db.internal/app

# Without expand — raw stored value
raw = c.secrets.get("myapp", "prod", path="/", name="DB_URL")
print(raw["value"])  # → postgres://${HOST}/app
```

See [CLI reference](cli.md) and [Python SDK](python-sdk.md) for the full
`--expand` / `expand=True` parameter documentation.
