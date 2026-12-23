CAS = {
  uid_key: ENV['CAS_UID_KEY'] || 'user',
  name_key: ENV['CAS_NAME_KEY'],
  header: ENV['CACHE_BUSTER_SECRET_HEADER'],
  token_url: ENV['OIDC_TOKEN_ENDPOINT'],
  secret: ENV['OIDC_CLIENT_SECRET']
}.freeze
REPLICA = ENV['REPLICA_DATABASE_URL']
