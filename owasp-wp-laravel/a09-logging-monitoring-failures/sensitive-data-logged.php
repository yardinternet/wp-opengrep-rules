<?php
// ruleid: sensitive-data-logged
error_log('DigiD login for ' . $bsn);
// ruleid: sensitive-data-logged
error_log('Aanvraag voor ' . $bsnNummer);
// ruleid: sensitive-data-logged
Log::info('Lookup', ['kvk_number' => $kvk]);
// ruleid: sensitive-data-logged
error_log('Hash: ' . $user->password_hash);
// ruleid: sensitive-data-logged
$this->logger->error('Request failed', ['headers' => $args['headers'], 'body' => $body]);
// ruleid: sensitive-data-logged
error_log(print_r($_POST, true));
// ruleid: sensitive-data-logged
resolve('teams')->$method('DataB', ['URI' => $_SERVER['REQUEST_URI'] ?? '']);
// ruleid: sensitive-data-logged
$this->plugin->getContainer()->get('message.logger')->debug($url, compact('arguments', 'response'));
// ruleid: sensitive-data-logged
Log::info('Form submitted', $request->all());
// ruleid: sensitive-data-logged
Log::debug('ZGW response', ['body' => wp_remote_retrieve_body($response)]);
// ruleid: sensitive-data-logged
trigger_error('Token refresh failed for ' . $accessToken, E_USER_WARNING);
// ruleid: sensitive-data-logged
$logger->warning('Login attempt', ['password' => $password]);
// ok: sensitive-data-logged
$this->logger->error('Request failed', ['status' => $code, 'zaak' => $zaakId]);
// ok: sensitive-data-logged
Log::info('User logged in', ['user_id' => $user->id]);
// ok: sensitive-data-logged
error_log('Sync finished: ' . $count . ' items');
// ok: sensitive-data-logged
$cache->set('token', $token);
// ok: sensitive-data-logged
error_log('Issued tokens: ' . $tokenCount);
// ok: sensitive-data-logged
Log::info('Token refreshed', ['token_expires' => $token_expires, 'type' => $tokenType]);
// ok: sensitive-data-logged
$logger->info('Token state', ['expires' => $this->tokenExpiresAt]);
// ruleid: sensitive-data-logged
Log::debug('OAuth', ['access_token' => $tok]);
// ruleid: sensitive-data-logged
error_log('Refresh: ' . $refresh_token);
// ruleid: sensitive-data-logged
$logger->info('Auth', ['key' => $this->api_token]);
// ruleid: sensitive-data-logged
error_log('Secret ' . $data['client_secret']);
