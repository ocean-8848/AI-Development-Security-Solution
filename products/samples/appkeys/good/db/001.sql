CREATE TABLE tenant_settings (
  tenant_id uuid PRIMARY KEY,
  openai_api_key_ref text -- vault reference, not the value
);
