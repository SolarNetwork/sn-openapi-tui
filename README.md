# SolarNetwork API Explorer

`sn-api-explorer` is a terminal app for exploring the [SolarNetwork API][api]. It opens a
service's OpenAPI spec, lists its methods, and lets you fill in parameters, send requests and read
the responses. Requests to `/sec/` paths are signed with a SolarNetwork security token, using
either the [SNWS2][snws2] scheme or [HTTP Message Signatures (RFC 9421)][rfc9421].

It is built on [openapi-tui][openapi-tui], through SolarNetwork's [fork][fork] of it.

# Use

```sh
# explore SolarQuery, signing with your default s10k profile, if any
sn-api-explorer

# sign with a named s10k profile
sn-api-explorer -P home

# give the token on the command line; -p with no value asks for the secret
sn-api-explorer -u TOKEN_ID -p

# sign with RFC 9421 rather than SNWS2
sn-api-explorer --sign rfc9421
```

The token comes from the first of these that is set, as with the `s10k` tool:

1. a named [profile][profiles] in `~/.s10k/credentials`, given with `-P`;
2. the `-u` and `-p` options;
3. the `SN_TOKEN_ID` and `SN_TOKEN_SECRET` environment variables;
4. the default profile in `~/.s10k/credentials`.

Without a token, requests are sent unsigned. A profile's settings in `~/.s10k/config` can point
the app at other servers, through `service-urls`.

Signed requests go only to `https://data.solarnetwork.net`, the spec's own server, and the
profile's service URLs. `--sign-origin` adds others. In the app, `:auth` shows the token and lets
you change the signing method. Run `sn-api-explorer --help` for every option.

Settings are kept in `~/.config/sn-api-explorer`, and the log in `~/.local/share/sn-api-explorer`.
`SN_API_EXPLORER_LOGLEVEL=debug` adds more detail to the log.

# Building from source

You need:

- [Rust][rustup], installed with `rustup`. This project's `rust-toolchain.toml` selects the stable
  toolchain;
- a C compiler, for the libraries built from source:
  - on macOS, the Xcode Command Line Tools;
  - on Windows, the Visual Studio C++ build tools;
  - on Linux, `gcc` or `clang`, with `make` and `perl`, which building OpenSSL also needs.
    On Debian or Ubuntu, `sudo apt install build-essential perl` installs them.

Then run:

```sh
# the develop branch has the latest changes; main has releases
git clone --branch develop https://github.com/SolarNetwork/sn-openapi-tui.git
cd sn-openapi-tui
cargo build --release --locked
```

The app is built to `target/release/sn-api-explorer`, or `sn-api-explorer.exe` on Windows. To
install it into `~/.cargo/bin` instead, run `cargo install --path . --locked`.

## Tests and checks

```sh
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

## The openapi-tui fork

The app depends on the `solarnetwork` branch of [SolarNetwork/openapi-tui][fork]. That branch
merges the changes that SolarNetwork plans to offer to openapi-tui. `Cargo.lock` pins the branch's
commit. To move to the newest commit, run:

```sh
cargo update -p openapi-tui
```

To build against a local clone of the fork, add this to `Cargo.toml`, but don't commit it:

```toml
[patch."https://github.com/SolarNetwork/openapi-tui"]
openapi-tui = { path = "../openapi-tui" }
```

# License

[Apache License 2.0](LICENSE). openapi-tui is under the MIT License.

[api]: https://github.com/SolarNetwork/solarnetwork/wiki/SolarNet-API
[fork]: https://github.com/SolarNetwork/openapi-tui
[openapi-tui]: https://github.com/zaghaghi/openapi-tui
[profiles]: https://solarnetwork.github.io/sn-cli/profiles/
[rfc9421]: https://github.com/SolarNetwork/solarnetwork/wiki/SolarNet-API-authentication-scheme-Message-Signatures
[rustup]: https://rustup.rs/
[snws2]: https://github.com/SolarNetwork/solarnetwork/wiki/SolarNet-API-authentication-scheme-V2
