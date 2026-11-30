{
  pkgs ? import <nixpkgs> { },
  ...
}:
pkgs.mkShell {
  packages = [
    pkgs.yq
    (pkgs.python3.withPackages (pp: with pp; [
      ruamel-yaml
      numpy
      pandas
      sarif-om
      jschema-to-python
      typer
    ]))
  ];
}
