require 'spec_helper'

describe Acme::Client::Resources::Challenges do
  let(:private_key) { generate_private_key }
  let(:client) do
    client = Acme::Client.new(private_key: private_key, directory: DIRECTORY_URL)
    client.new_account(contact: 'mailto:info@example.com', terms_of_service_agreed: true)
    client
  end

  let(:order) do
    client.new_order(identifiers: [{ type: 'dns', value: 'example.com' }])
  end
  let(:authorization) { client.authorization(url: order.authorization_urls.first) }
  let(:http01) { authorization.http01 }

  context 'reload', vcr: { cassette_name: 'challenge_reload' } do
    it 'reload reload the challenge' do
      expect { http01.reload }.not_to raise_error
      expect(http01.url).not_to be_nil
      expect(http01.validated).to be_nil
    end
  end

  context 'key_authorization', vcr: { cassette_name: 'challenge_key_authorization' } do
    it 'returns a key authorization' do
      token, jwk_thumbprint = http01.key_authorization.split('.')
      expect(token).to eq(http01.token)
      expect(jwk_thumbprint).to be_a(String)
    end
  end

  context 'request_validation' do
    it 'successfully verify the challenge', vcr: { cassette_name: 'challenge_verify_success' } do
      serve_once(http01.file_content) do
        expect {
          expect(http01.request_validation).to be(true)
        }.to_not raise_error

        expect {
          retry_until(condition: lambda { http01.status != 'pending' }) do
            http01.reload
          end
        }.to_not raise_error

        expect(http01.status).to eq('valid')
        expect(http01.validated).not_to be_nil
      end
    end

    it 'fail to verify the challenge and return the status', vcr: { cassette_name: 'challenge_verify_failure' } do
      serve_once("#{http01.file_content}-oops") do
        expect {
          expect(http01.request_validation).to be(true)
        }.to_not raise_error

        expect {
          retry_until(condition: lambda { http01.status != 'pending' }) do
            http01.reload
          end
        }.to_not raise_error

        expect(http01.status).to eq('invalid')
        expect(http01.error).to_not be_empty
        expect(http01.validated).not_to be_nil
      end
    end
  end

  context 'unsupported challenge types' do
    it 'preserves the wire challenge_type on Unsupported challenges' do
      challenge = Acme::Client::Resources::Challenges.new(
        nil,
        type: 'tls-alpn-01',
        status: 'pending',
        url: 'https://ca.example/acme/chall/1',
        token: 'token-1',
      )

      expect(challenge).to be_a(Acme::Client::Resources::Challenges::Unsupported)
      expect(challenge.challenge_type).to eq('tls-alpn-01')
      expect(challenge.to_h[:type]).to eq('tls-alpn-01')
    end

    it 'enumerates challenge_type across mixed supported and unsupported challenges' do
      authz = Acme::Client::Resources::Authorization.new(
        nil,
        url: 'https://ca.example/acme/authz/1',
        identifier: { 'type' => 'dns', 'value' => 'example.com' },
        status: 'pending',
        expires: '2030-01-01T00:00:00Z',
        challenges: [
          { 'type' => 'http-01', 'status' => 'pending', 'url' => 'https://ca.example/c/1', 'token' => 't1' },
          { 'type' => 'tls-alpn-01', 'status' => 'pending', 'url' => 'https://ca.example/c/2', 'token' => 't2' },
          { 'type' => 'dns-01', 'status' => 'pending', 'url' => 'https://ca.example/c/3', 'token' => 't3' },
        ],
      )

      expect(authz.challenges.map(&:challenge_type)).to eq(%w[http-01 tls-alpn-01 dns-01])
    end
  end
end
