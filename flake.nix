{
  description = "Manage the scan profiles of a ScanSnap iX1600 over Wi-Fi, without ScanSnap Home";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAll (pkgs: {
        default = pkgs.python3Packages.buildPythonApplication {
          pname = "scansnap-profiles";
          version = "0.1.0";
          pyproject = true;
          src = self;
          build-system = [ pkgs.python3Packages.setuptools ];
          dependencies = [ pkgs.python3Packages.cryptography ];
          # The tests start a fake scanner on loopback (IPv4, and IPv6 where present).
          checkPhase = ''
            runHook preCheck
            python3 -m unittest -v test_scansnap
            runHook postCheck
          '';
          meta = {
            description = "Manage the scan profiles of a ScanSnap iX1600 without ScanSnap Home";
            license = pkgs.lib.licenses.mit;
            mainProgram = "scansnap";
          };
        };
      });
      checks = forAll (pkgs: {
        default = self.packages.${pkgs.system}.default;
      });
      formatter = forAll (pkgs: pkgs.nixfmt-rfc-style);
    };
}
