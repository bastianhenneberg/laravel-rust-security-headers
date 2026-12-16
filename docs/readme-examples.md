# The README's examples, compiled

The README shows each example as you would write it. Here each one, under the README's section it stands in, has
what it needs around it to compile, in lines starting with `#` that rustdoc hides: `cargo test --doc` compiles them,
and `tests/readme.rs` checks that both READMEs show the same code as these, the German one with its comments
translated.

## Example 1 – the introduction

```rust,no_run
# use laravel::Application;
# use laravel_rust_security_headers::SecurityHeadersServiceProvider;
# Application::configure().with_providers(|providers| {
providers.add(SecurityHeadersServiceProvider::new());
# });
```

## Example 2 – Register the provider

```rust,no_run
# use laravel::Application;
use laravel_rust_security_headers::SecurityHeadersServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(SecurityHeadersServiceProvider::new());
    })
# ;
```

## Example 3 – Your proxy

```rust,no_run
# laravel::Application::configure()
.with_middleware(|middleware, _| {
    middleware.trust_proxies(["127.0.0.1"]);
})
# ;
```

## Example 4 – The policy

```rust
use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, SecurityHeadersServiceProvider, Source};

let provider = SecurityHeadersServiceProvider::new().content_security_policy(
    ContentSecurityPolicy::strict()
        .allow(Directive::ImgSrc, Source::host("https://avatars.example.com"))
        .allow(Directive::FrameAncestors, Source::SelfOrigin),
);
```

## Example 5 – Hashes

```rust
use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, Source};

let policy = ContentSecurityPolicy::strict()
    .allow(Directive::StyleSrc, Source::sha256("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="));
```

## Example 6 – Reporting violations

```rust
use laravel_rust_security_headers::SecurityHeadersServiceProvider;

let provider = SecurityHeadersServiceProvider::new().report_violations();
```

## Example 7 – Trying a stricter policy

```rust
use laravel_rust_security_headers::{ContentSecurityPolicy, Directive, SecurityHeadersServiceProvider, Source};

let provider = SecurityHeadersServiceProvider::new()
    // `img-src 'self'`, without `data:`: `'none'` empties the directive, `'self'` replaces it.
    .report_only_policy(
        ContentSecurityPolicy::strict()
            .allow(Directive::ImgSrc, Source::None)
            .allow(Directive::ImgSrc, Source::SelfOrigin),
    )
    .report_violations();
```

## Example 8 – The other headers

```rust
use laravel_rust_security_headers::{
    Allow, CrossOriginOpenerPolicy, CrossOriginResourcePolicy, Feature, PermissionsPolicy, ReferrerPolicy,
    SecurityHeadersServiceProvider,
};

let provider = SecurityHeadersServiceProvider::new()
    .referrer_policy(ReferrerPolicy::NoReferrer)
    .permissions_policy(PermissionsPolicy::strict().allow(Feature::Camera, Allow::SelfOrigin))
    .cross_origin_opener_policy(CrossOriginOpenerPolicy::SameOriginAllowPopups)
    .cross_origin_resource_policy(CrossOriginResourcePolicy::SameSite);
```
