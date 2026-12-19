# Standup's bearer token: base64url(JSON payload) + "." + base64url(HMAC-SHA256
# of that first part, keyed with JWT_SECRET). The payload is sub, team, admin, exp.
module Token
  module_function

  def sign(payload)
    raw = Base64.urlsafe_encode64(payload.to_json, padding: false)
    "#{raw}.#{mac(raw)}"
  end

  # The payload of a token that is well formed, signed by us and not expired; else nil.
  def verify(token)
    return nil unless token.count(".") == 1

    raw, sig = token.split(".", -1)
    return nil unless ActiveSupport::SecurityUtils.secure_compare(sig, mac(raw))

    payload = JSON.parse(Base64.urlsafe_decode64(raw))
    return nil if payload.fetch("exp", 0) < Time.now.to_f

    payload
  end

  def mac(raw)
    digest = OpenSSL::HMAC.digest("SHA256", Rails.configuration.x.jwt_secret, raw)
    Base64.urlsafe_encode64(digest, padding: false)
  end
end
