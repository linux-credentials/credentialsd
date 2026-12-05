{
  description = "credentialsd — WebAuthn credential portal backend for Linux";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = {
    self,
    nixpkgs,
  }: let
    systems = ["x86_64-linux" "aarch64-linux"];
    forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
  in {
    packages = forAllSystems (pkgs: {
      credentialsd = pkgs.callPackage ./nix/package.nix {src = self;};
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.credentialsd;
    });

    devShells = forAllSystems (pkgs: {
      default = pkgs.mkShell {
        inputsFrom = [self.packages.${pkgs.stdenv.hostPlatform.system}.credentialsd];
        packages = [pkgs.rust-analyzer];
      };
    });
  };
}
