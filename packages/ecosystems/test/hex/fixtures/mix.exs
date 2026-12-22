defmodule Example.MixProject do
  use Mix.Project

  # Never evaluated by cvecatcher: only the literal deps list is read.
  def project do
    [
      app: :example,
      version: "0.1.0",
      elixir: "~> 1.17",
      deps: deps(),
      description: """
      A heredoc with "quotes" and a {:fake, "~> 9.9"} tuple that is not a dependency.
      """
    ]
  end

  defp deps do
    [
      {:phoenix, "~> 1.8.2"},
      {:plug, "~> 1.13", override: true},
      # A renamed package: the app is hpack, the Hex package hpack_erl.
      {:hpack, "~> 0.3.0", hex: :hpack_erl},
      {:cloak, "~> 1.1"},
      {:ex_aws, "~> 2.5", runtime: Mix.env() in [:dev, :prod]},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:bamboo_postmark, git: "https://github.com/example/bamboo_postmark.git", branch: "main"},
      {:shared_lib, path: "../shared_lib"},
      {:internal_auth, "~> 0.4", organization: "acme"},
      {:release_only, "~> 1.0", only: [:prod, :ce]}
    ] ++ extra_deps()
  end

  defp extra_deps, do: [{:not_parsed, "~> 1.0"}]
end
