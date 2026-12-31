{
  perSystem =
    { pythonSet, ... }:
    {
      checks = { inherit (pythonSet.mksd.passthru.tests) lint coverage; };
    };
}
