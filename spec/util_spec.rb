require 'spec_helper'

describe Acme::Client::JWK do
  context '#decode_link_headers' do
    let(:example) do
      '<uri1>; rel="up", <uri2>; rel="alt", <uri3>; rel="alt"'
    end

    it 'extract link value and in a hash with rel as they key' do
      links = Acme::Client::Util.decode_link_headers(example)
      expect(links).to be_a(Hash)
      expect(links['up']).to eq(['uri1'])
      expect(links['alt'].sort).to eq(%w(uri2 uri3).sort)
    end

    it 'parses unquoted token rel values' do
      links = Acme::Client::Util.decode_link_headers('<https://ca.example/alt>; rel=alternate')
      expect(links).to eq('alternate' => ['https://ca.example/alt'])
    end

    it 'parses parameters before rel and commas inside quoted parameters or URIs' do
      header = '<https://ca.example/a,b>; type="application/pem-certificate-chain"; title="a, b; rel=\"wrong\""; REL="alternate"'
      links = Acme::Client::Util.decode_link_headers(header)
      expect(links).to eq('alternate' => ['https://ca.example/a,b'])
    end

    it 'uses the first rel parameter and handles space-separated relation types' do
      header = '<https://ca.example/alt>; rel="alternate up"; rel="ignored"'
      links = Acme::Client::Util.decode_link_headers(header)
      expect(links).to eq(
        'alternate' => ['https://ca.example/alt'],
        'up' => ['https://ca.example/alt'],
      )
    end

    it 'skips malformed entries and entries without rel' do
      header = 'garbage, <https://ca.example/no-rel>; title="x", <https://ca.example/alt>; rel=alternate, <unclosed'
      links = Acme::Client::Util.decode_link_headers(header)
      expect(links).to eq('alternate' => ['https://ca.example/alt'])
    end

    it 'returns an empty hash for empty or completely malformed headers' do
      expect(Acme::Client::Util.decode_link_headers('')).to eq({})
      expect(Acme::Client::Util.decode_link_headers('not a link header')).to eq({})
      expect(Acme::Client::Util.decode_link_headers('<https://ca.example/alt>; title="unterminated')).to eq({})
    end
  end
end
