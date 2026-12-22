# RubyGems reference order: Gem::Version#<=>. Usage: ruby rubygems.rb inputs... > ../rubygems.json
require 'json'
seen = {}
vals = ARGV.flat_map { |p| File.read(p, encoding: 'utf-8').split("\n", -1) }.reject { |l| l.empty? || l.start_with?('#') || seen[l] || !(seen[l] = true) }
ok, bad = vals.partition { |v| Gem::Version.correct?(v) }
sorted = ok.each_with_index.sort { |(a, i), (b, j)| c = Gem::Version.new(a) <=> Gem::Version.new(b); c.zero? ? i <=> j : c }.map(&:first)
order = []
sorted.each { |v| (order.last && (Gem::Version.new(order.last[0]) <=> Gem::Version.new(v)).zero?) ? order.last << v : order << [v] }
puts JSON.pretty_generate({ ecosystems: ['rubygems'], reference: "rubygems #{Gem::VERSION} (Gem::Version#<=>)", recordedWith: 'record/rubygems.rb', order: order, rejected: bad.sort })
