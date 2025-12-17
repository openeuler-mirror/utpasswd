## utpasswd

[简体中文](./README.md) | [English](./README.en.md)

utpasswd is a fundamental command-line project. This project rewrites basic Linux commands using the Rust language, supporting both server and desktop scenarios. Leveraging Rust's safety features, it aims to provide more secure operating system foundational commands.

#### Environment Requirements

Rust (`cargo`, `rustc`) >= 1.82.0

#### Build Instructions

We use `Cargo` to build the `utpasswd` binary.

```shell
cd selinux_utils && make 
cd .. && cargo build
```

This command will build a binary named `utpasswd` and the dynamic library file `libselinux_utils.so`.

#### Contributing

1.  Fork the repository
2.  Create a new Feat_xxx branch
3.  Commit your changes
4.  Create a Pull Request

#### Open Source License

utpasswd is released under the [GPL-2.0-or-later](LICENSE) license.

