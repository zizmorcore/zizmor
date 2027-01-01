use zizmor_dev::{Zizmor, input_under_test};

#[test]
fn test_adhoc_packages() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test("adhoc-packages.yml"))
            .run()?,
        @"
    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:18:14
       |
    17 |       - name: vulnerable-1
       |         ---- this step
    18 |         run: gem install rake
       |              ^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:22:14
       |
    21 |       - name: vulnerable-2
       |         ---- this step
    22 |         run: gem install rake rspec
       |              ^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:26:14
       |
    25 |       - name: vulnerable-3
       |         ---- this step
    26 |         run: gem install rake:13.0.6
       |              ^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:30:14
       |
    29 |       - name: vulnerable-4
       |         ---- this step
    30 |         run: gem install rake -v 13.0.6
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:34:14
       |
    33 |       - name: vulnerable-5
       |         ---- this step
    34 |         run: gem install --no-document rake
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:38:14
       |
    37 |       - name: vulnerable-5a
       |         ---- this step
    38 |         run: gem i rake
       |              ^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:44:11
       |
    41 |       - name: vulnerable-6
       |         ---- this step
    ...
    44 |           gem install foo
       |           ^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:45:11
       |
    41 |       - name: vulnerable-6
       |         ---- this step
    ...
    45 |           gem install bar
       |           ^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:50:14
       |
    49 |       - name: vulnerable-7
       |         ---- this step
    50 |         run: npm install lodash
       |              ^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:54:14
       |
    53 |       - name: vulnerable-8
       |         ---- this step
    54 |         run: npm install oxlint@1.55.0
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:56:14
       |
    55 |       - name: vulnerable-8a
       |         ---- this step
    56 |         run: npm install oxlint@^1.55.0
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:60:14
       |
    59 |       - name: vulnerable-9
       |         ---- this step
    60 |         run: npm install --no-fund oxlint@1.55.0
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:64:14
       |
    63 |       - name: vulnerable-9a
       |         ---- this step
    64 |         run: npm i lodash
       |              ^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:68:14
       |
    67 |       - name: vulnerable-9b
       |         ---- this step
    68 |         run: npm add lodash
       |              ^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:72:14
       |
    71 |       - name: vulnerable-10
       |         ---- this step
    72 |         run: cargo install ripgrep
       |              ^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:75:14
       |
    74 |       - name: vulnerable-10a
       |         ---- this step
    75 |         run: cargo install --locked cargo-audit@0.21.2
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:78:14
       |
    77 |       - name: vulnerable-10b
       |         ---- this step
    78 |         run: cargo binstall -y cargo-nextest
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:81:14
       |
    80 |       - name: vulnerable-10c
       |         ---- this step
    81 |         run: cargo-binstall cargo-nextest
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:85:14
       |
    84 |       - name: vulnerable-11
       |         ---- this step
    85 |         run: go install golang.org/x/vuln/cmd/govulncheck@latest
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
      --> @@INPUT@@:88:14
       |
    87 |       - name: vulnerable-11a
       |         ---- this step
    88 |         run: go run mvdan.cc/gofumpt@v0.7.0 -l .
       |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
       |
       = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:142:14
        |
    141 |       - name: vulnerable-pwsh-1
        |         ---- this step
    142 |         run: gem install rake
        |              ^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:146:14
        |
    145 |       - name: vulnerable-pwsh-2
        |         ---- this step
    146 |         run: npm install lodash
        |              ^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:150:14
        |
    149 |       - name: vulnerable-pwsh-3
        |         ---- this step
    150 |         run: npm i lodash
        |              ^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:154:14
        |
    153 |       - name: vulnerable-pwsh-4
        |         ---- this step
    154 |         run: npm install lodash@1.2.3
        |              ^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:156:14
        |
    155 |       - name: vulnerable-pwsh-4a
        |         ---- this step
    156 |         run: npm install lodash@^1.2.3
        |              ^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:162:11
        |
    159 |       - name: vulnerable-pwsh-5
        |         ---- this step
    ...
    162 |           gem install foo
        |           ^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:167:14
        |
    166 |       - name: vulnerable-pwsh-6
        |         ---- this step
    167 |         run: gem install foo bar baz
        |              ^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:171:14
        |
    170 |       - name: vulnerable-pwsh-7
        |         ---- this step
    171 |         run: gem install foo@1.2.3
        |              ^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:175:14
        |
    174 |       - name: vulnerable-pwsh-8
        |         ---- this step
    175 |         run: cargo install ripgrep
        |              ^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:178:14
        |
    177 |       - name: vulnerable-pwsh-9
        |         ---- this step
    178 |         run: cargo binstall cargo-nextest
        |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:181:14
        |
    180 |       - name: vulnerable-pwsh-10
        |         ---- this step
    181 |         run: go install golang.org/x/vuln/cmd/govulncheck@latest
        |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:184:14
        |
    183 |       - name: vulnerable-pwsh-11
        |         ---- this step
    184 |         run: go run mvdan.cc/gofumpt@v0.7.0 .
        |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    32 findings: 0 informational, 32 low, 0 medium, 0 high
    "
    );

    Ok(())
}
