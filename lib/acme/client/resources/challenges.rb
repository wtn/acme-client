# frozen_string_literal: true

module Acme::Client::Resources::Challenges
  require 'acme/client/resources/challenges/base'
  require 'acme/client/resources/challenges/http01'
  require 'acme/client/resources/challenges/dns01'
  require 'acme/client/resources/challenges/dns_account01'
  require 'acme/client/resources/challenges/unsupported_challenge'

  CHALLENGE_TYPES = {
    'http-01' => Acme::Client::Resources::Challenges::HTTP01,
    'dns-01' => Acme::Client::Resources::Challenges::DNS01,
    'dns-account-01' => Acme::Client::Resources::Challenges::DNSAccount01
  }

  def self.new(client, type:, **arguments)
    challenge_class = CHALLENGE_TYPES[type]
    if challenge_class
      challenge_class.new(client, **arguments)
    else
      Unsupported.new(client, type: type, **arguments)
    end
  end
end
