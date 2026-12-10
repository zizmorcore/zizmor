use zizmor_dev::{Zizmor, input_under_test};

#[test]
fn test_superfluous_actions() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test("superfluous-actions.yml"))
            .args(["--persona=pedantic"])
            .run()?,
        @"
    info[superfluous-actions]: action functionality is already included by the runner
      --> @@INPUT@@:16:15
       |
    15 |       - name: setup rust
       |         ---------------- this step
    16 |         uses: dtolnay/rust-toolchain@086dfa4efe372cfb6b375460a56e26a62a873d2e # 1.93.1
       |               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ use `rustup` and/or `cargo` in a script step
       |
       = note: audit confidence → Medium

    info[superfluous-actions]: action functionality is already included by the runner
      --> @@INPUT@@:19:15
       |
    18 |       - name: update comment
       |         -------------------- this step
    19 |         uses: peter-evans/create-or-update-comment@e8674b075228eee787fea43ef493e45ece1004c9 # v5.0.0
       |               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ use `gh pr comment` or `gh issue comment` in a script step
       |
       = note: audit confidence → Low

    3 findings (1 ignored): 2 informational, 0 low, 0 medium, 0 high
    ");

    Ok(())
}

#[test]
fn test_superfluous_actions_container_job() -> anyhow::Result<()> {
    // Regression test for #2622: steps in jobs with a job-level `container:`
    // are skipped (the container image doesn't necessarily include the
    // runner's pre-installed tools), while the same step on a host job is
    // still flagged.
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test(
                "superfluous-actions/container-job.yml"
            ))
            .args(["--persona=pedantic"])
            .run()?,
        @"
    error[unpinned-images]: unpinned image references
      --> @@INPUT@@:17:5
       |
    17 |     container: fedora:latest
       |     ^^^^^^^^^^^^^^^^^^^^^^^^ container image uses the floating 'latest' tag
       |
       = note: audit confidence → High

    info[superfluous-actions]: action functionality is already included by the runner
      --> @@INPUT@@:28:15
       |
    27 |       - name: setup rust
       |         ---------------- this step
    28 |         uses: dtolnay/rust-toolchain@086dfa4efe372cfb6b375460a56e26a62a873d2e # 1.93.1
       |               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ use `rustup` and/or `cargo` in a script step
       |
       = note: audit confidence → Medium

    2 findings: 1 informational, 0 low, 0 medium, 1 high
    "
    );

    Ok(())
}
