{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { nixpkgs, ... }: {
    devShells = nixpkgs.lib.genAttrs [ "aarch64-linux" "x86_64-linux" "aarch64-darwin" ] (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        llvm = pkgs.llvmPackages_22;
      in
      {
        # Use LLVM Clang and libc++ on all platforms, with Clang-Tidy, Clang-Format, and Clangd from
        # the same LLVM version as the compiler
        default = pkgs.mkShell.override { stdenv = llvm.libcxxStdenv; } {
          packages = with pkgs; [
            # Make the tools use libc++ headers on all platforms to match the compiler
            (llvm.clang-tools.override { enableLibcxx = true; })

            ast-grep
            cmake
            codebook
            conan
            just
            termshark
          ];

          # Conan's standard library detection for Clang on Linux can't distinguish libc++ from
          # libstdc++, so pass this through to be read in the `justfile` recipe. Conan then adds
          # `-stdlib=libc++`, which the Nixpkgs Clang wrapper makes redundant when compiling, and
          # dependencies built with `-Werror` would fail on the resulting unused argument warning.
          shellHook = ''
            export CONAN_EXTRA_ARGS="--settings:all=compiler.libcxx=libc++ \
              --conf:all=tools.build:cxxflags=['-Wno-unused-command-line-argument']"
          '';
        };
      }
    );
  };
}
