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
       --> @@INPUT@@:110:14
        |
    109 |       - name: vulnerable-pwsh-1
        |         ---- this step
    110 |         run: gem install rake
        |              ^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:114:14
        |
    113 |       - name: vulnerable-pwsh-2
        |         ---- this step
    114 |         run: npm install lodash
        |              ^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:118:14
        |
    117 |       - name: vulnerable-pwsh-3
        |         ---- this step
    118 |         run: npm i lodash
        |              ^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:122:14
        |
    121 |       - name: vulnerable-pwsh-4
        |         ---- this step
    122 |         run: npm install lodash@1.2.3
        |              ^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:124:14
        |
    123 |       - name: vulnerable-pwsh-4a
        |         ---- this step
    124 |         run: npm install lodash@^1.2.3
        |              ^^^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:130:11
        |
    127 |       - name: vulnerable-pwsh-5
        |         ---- this step
    ...
    130 |           gem install foo
        |           ^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:135:14
        |
    134 |       - name: vulnerable-pwsh-6
        |         ---- this step
    135 |         run: gem install foo bar baz
        |              ^^^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    help[adhoc-packages]: ad-hoc installation of packages
       --> @@INPUT@@:139:14
        |
    138 |       - name: vulnerable-pwsh-7
        |         ---- this step
    139 |         run: gem install foo@1.2.3
        |              ^^^^^^^^^^^^^^^^^^^^^ installs a package outside of a lockfile
        |
        = note: audit confidence → High

    22 findings: 0 informational, 22 low, 0 medium, 0 high
    "
    );

    Ok(())
}
