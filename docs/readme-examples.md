# The README's examples, compiled

The README shows each example as you would write it. Here each one has what it needs around it to compile, in lines
starting with `#` that rustdoc hides: `cargo test --doc` compiles them, and `tests/readme.rs` checks that both READMEs
show the same code as these, the German one with its comments translated. The guide's examples, in `docs/guide.md`,
are compiled as part of the crate's documentation.

## Example 1 – Quick start

```rust,no_run
# use laravel::Application;
use laravel_rust_security_headers::SecurityHeadersServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(SecurityHeadersServiceProvider::new());
    })
# ;
```

## Example 2 – Quick start: a host to allow

```rust,no_run
# use laravel::Application;
use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, SecurityHeadersServiceProvider, Source};

Application::configure()
    .with_providers(|providers| {
        providers.add(SecurityHeadersServiceProvider::new().content_security_policy(
            ContentSecurityPolicy::strict().allow(Directive::ImgSrc, Source::host("https://avatars.example.com")),
        ));
    })
# ;
```
