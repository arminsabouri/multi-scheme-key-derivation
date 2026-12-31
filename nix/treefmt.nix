# The flake module also provides `nix fmt` and the treefmt check.
{ inputs, ... }:
{
  imports = [ inputs.treefmt-nix.flakeModule ];

  perSystem.treefmt.programs = {
    ruff-format = {
      enable = true;
      # Keep the layout of the BIP reference implementations
      excludes = [
        "src/mksd/secp521r1_schnorr.py"
        "src/mksd/bech32m.py"
      ];
    };
    nixfmt.enable = true;
    just.enable = true;
  };
}
