class Acme::Client::Resources::Challenges::Unsupported < Acme::Client::Resources::Challenges::Base
  attr_reader :challenge_type

  def to_h
    super.merge(type: challenge_type)
  end

  private

  def assign_attributes(type: nil, **arguments)
    @challenge_type = type unless type.nil?
    super(**arguments)
  end
end
