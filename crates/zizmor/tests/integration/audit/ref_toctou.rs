use zizmor_dev::{Zizmor, input_under_test};

#[test]
fn test_issue_comment() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test("ref-toctou/issue-comment.yml"))
            .args(["--persona=regular"])
            .run()?,
        @"
    warning[ref-toctou]: checkout of a reference that can change after review
      --> @@INPUT@@:23:30
       |
     4 |   issue_comment: # zizmor: ignore[dangerous-triggers]
       |   ------------- runs in response to a comment
    ...
    20 |         uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
       |               --------------------------------------------------------- this checkout
    ...
    23 |           ref: refs/pull/${{ github.event.issue.number }}/head
       |                              ^^^^^^^^^^^^^^^^^^^^^^^^^ can point to a newer commit when the checkout runs
       |
       = note: audit confidence → High

    warning[ref-toctou]: checkout of a reference that can change after review
      --> @@INPUT@@:29:30
       |
     4 |   issue_comment: # zizmor: ignore[dangerous-triggers]
       |   ------------- runs in response to a comment
    ...
    26 |         uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
       |               --------------------------------------------------------- this checkout
    ...
    29 |           ref: refs/pull/${{ github.event.issue.number }}/merge
       |                              ^^^^^^^^^^^^^^^^^^^^^^^^^ can point to a newer commit when the checkout runs
       |
       = note: audit confidence → High

    warning[ref-toctou]: checkout of a reference that can change after review
      --> @@INPUT@@:35:49
       |
     4 |   issue_comment: # zizmor: ignore[dangerous-triggers]
       |   ------------- runs in response to a comment
    ...
    32 |         uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
       |               --------------------------------------------------------- this checkout
    ...
    35 |           ref: ${{ format('refs/pull/{0}/head', github.event.issue.number) }}
       |                                                 ^^^^^^^^^^^^^^^^^^^^^^^^^ can point to a newer commit when the checkout runs
       |
       = note: audit confidence → High

    warning[ref-toctou]: checkout of a reference that can change after review
      --> @@INPUT@@:41:30
       |
     4 |   issue_comment: # zizmor: ignore[dangerous-triggers]
       |   ------------- runs in response to a comment
    ...
    38 |         uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
       |               --------------------------------------------------------- this checkout
    ...
    41 |           ref: refs/pull/${{ github['event']['issue']['number'] }}/head
       |                              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ can point to a newer commit when the checkout runs
       |
       = note: audit confidence → High

    warning[ref-toctou]: checkout of a reference that can change after review
      --> @@INPUT@@:47:20
       |
     4 |   issue_comment: # zizmor: ignore[dangerous-triggers]
       |   ------------- runs in response to a comment
    ...
    44 |         uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
       |               --------------------------------------------------------- this checkout
    ...
    47 |           ref: ${{ github.event.issue.number }}
       |                    ^^^^^^^^^^^^^^^^^^^^^^^^^ can point to a newer commit when the checkout runs
       |
       = note: audit confidence → High

    warning[ref-toctou]: checkout of a reference that can change after review
      --> @@INPUT@@:53:39
       |
     4 |   issue_comment: # zizmor: ignore[dangerous-triggers]
       |   ------------- runs in response to a comment
    ...
    50 |         uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
       |               --------------------------------------------------------- this checkout
    ...
    53 |           ref: refs/tags/reviewed-${{ github.event.issue.number }}
       |                                       ^^^^^^^^^^^^^^^^^^^^^^^^^ can point to a newer commit when the checkout runs
       |
       = note: audit confidence → High

    7 findings (1 ignored): 0 informational, 0 low, 6 medium, 0 high
    "
    );

    Ok(())
}

#[test]
fn test_other_trigger() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test("ref-toctou/other-trigger.yml"))
            .args(["--persona=auditor"])
            .run()?,
        @"No findings to report. Good job!"
    );

    Ok(())
}
