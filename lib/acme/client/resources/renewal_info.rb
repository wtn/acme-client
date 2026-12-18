# frozen_string_literal: true

class Acme::Client::Resources::RenewalInfo
  attr_reader :ari_id, :suggested_window, :explanation_url, :retry_after, :retry_after_time

  def initialize(client, **arguments)
    @client = client
    assign_attributes(**arguments)
  end

  def reload
    assign_attributes(**@client.renewal_info(ari_id: ari_id).to_h)
  end

  def suggested_window_start
    return nil unless suggested_window.is_a?(Hash)

    suggested_window.fetch('start', nil)
  end

  def suggested_window_end
    return nil unless suggested_window.is_a?(Hash)

    suggested_window.fetch('end', nil)
  end

  def suggested_renewal_time
    return nil unless suggested_window_start && suggested_window_end

    begin
      start_time = DateTime.rfc3339(suggested_window_start).to_time
      end_time = DateTime.rfc3339(suggested_window_end).to_time
    rescue ArgumentError, TypeError
      return nil
    end
    window_duration = end_time - start_time
    return nil unless window_duration.positive?

    random_offset = rand(0.0..window_duration)
    selected_time = start_time + random_offset

    selected_time > Time.now ? selected_time : Time.now
  end

  def to_h
    {
      ari_id: ari_id,
      suggested_window: suggested_window,
      explanation_url: explanation_url,
      retry_after: retry_after
    }
  end

  private

  def assign_attributes(ari_id:, suggested_window:, explanation_url: nil, retry_after: nil)
    @ari_id = ari_id
    @suggested_window = suggested_window
    @explanation_url = explanation_url
    @retry_after = retry_after
    @retry_after_time = Acme::Client::Util.parse_retry_after(retry_after)
  end
end
