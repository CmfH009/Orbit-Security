<?php
/**
 * Plugin Name:       Orbit Security for MainWP
 * Plugin URI:        https://cmfh009.github.io/Orbit-Security/
 * Description:       Lightweight passive DNS, dangling CNAME, and DMARC/SPF hygiene widget for MainWP agency dashboards.
 * Version:           1.2.4
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            Orbit Security (Carson Haynes)
 * Author URI:        https://cmfh009.github.io/Orbit-Security/
 * License:           MIT
 * License URI:       https://opensource.org/licenses/MIT
 * Text Domain:       orbit-security-mainwp
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class Orbit_Security_MainWP_Connector {

    const OPTION_KEY = 'orbit_security_mainwp_settings';

    public static function init() {
        add_filter( 'mainwp_getextensions', array( __CLASS__, 'register_extension' ) );
        add_action( 'admin_menu', array( __CLASS__, 'register_menu' ) );
        add_action( 'admin_post_orbit_security_save_settings', array( __CLASS__, 'handle_save_settings' ) );
    }

    public static function register_extension( $extensions ) {
        $extensions[] = array(
            'plugin'   => __FILE__,
            'api'      => 'orbit-security-mainwp',
            'mainwp'   => false,
            'callback' => array( __CLASS__, 'render_dashboard_page' ),
            'name'     => 'Orbit Security Perimeter',
        );
        return $extensions;
    }

    public static function register_menu() {
        add_submenu_page(
            'mainwp_tab',
            'Orbit Security Perimeter',
            'Orbit Security',
            'manage_options',
            'orbit-security-mainwp',
            array( __CLASS__, 'render_dashboard_page' )
        );
    }

    public static function handle_save_settings() {
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( esc_html__( 'Unauthorized request.', 'orbit-security-mainwp' ) );
        }
        check_admin_referer( 'orbit_security_save_settings_nonce' );

        $api_url = isset( $_POST['orbit_api_url'] ) ? esc_url_raw( wp_unslash( $_POST['orbit_api_url'] ) ) : '';
        $api_key = isset( $_POST['orbit_api_key'] ) ? sanitize_text_field( wp_unslash( $_POST['orbit_api_key'] ) ) : '';

        update_option(
            self::OPTION_KEY,
            array(
                'api_url' => $api_url,
                'api_key' => $api_key,
            )
        );

        wp_safe_redirect( admin_url( 'admin.php?page=orbit-security-mainwp&saved=1' ) );
        exit;
    }

    public static function query_passive_doh( $domain ) {
        $clean = strtolower( trim( preg_replace( '/[^a-zA-Z0-9.-]/', '', $domain ) ) );
        if ( empty( $clean ) ) {
            return array( 'domain' => '', 'dmarc' => 'UNKNOWN', 'spf' => 'UNKNOWN' );
        }

        $dmarc = self::fetch_txt_match( '_dmarc.' . $clean, 'v=DMARC1' );
        $spf   = self::fetch_txt_match( $clean, 'v=spf1' );

        return array(
            'domain' => $clean,
            'dmarc'  => $dmarc ? $dmarc : 'MISSING',
            'spf'    => $spf ? $spf : 'MISSING',
        );
    }

    private static function fetch_txt_match( $host, $prefix ) {
        $url      = 'https://cloudflare-dns.com/dns-query?name=' . rawurlencode( $host ) . '&type=TXT';
        $response = wp_remote_get(
            $url,
            array(
                'timeout' => 6,
                'headers' => array( 'Accept' => 'application/dns-json' ),
            )
        );
        if ( is_wp_error( $response ) ) {
            return '';
        }
        $body = json_decode( wp_remote_retrieve_body( $response ), true );
        if ( empty( $body['Answer'] ) || ! is_array( $body['Answer'] ) ) {
            return '';
        }
        foreach ( $body['Answer'] as $ans ) {
            $data = isset( $ans['data'] ) ? trim( (string) $ans['data'], '"' ) : '';
            if ( stripos( $data, $prefix ) !== false ) {
                return $data;
            }
        }
        return '';
    }

    public static function render_dashboard_page() {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }
        $settings = get_option( self::OPTION_KEY, array( 'api_url' => '', 'api_key' => '' ) );
        $test_dom = isset( $_GET['orbit_domain'] ) ? sanitize_text_field( wp_unslash( $_GET['orbit_domain'] ) ) : '';
        $result   = $test_dom ? self::query_passive_doh( $test_dom ) : null;
        ?>
        <div class="wrap">
            <h1>Orbit Security &mdash; Passive DNS &amp; DMARC Perimeter</h1>
            <p>Check MainWP client domains over passive RFC-8484 DNS-over-HTTPS with zero intrusive scanning.</p>

            <form method="get" action="">
                <input type="hidden" name="page" value="orbit-security-mainwp" />
                <label for="orbit_domain"><strong>Quick Passive DoH Audit:</strong></label>
                <input type="text" id="orbit_domain" name="orbit_domain" value="<?php echo esc_attr( $test_dom ); ?>" placeholder="clientbrand.com" />
                <button type="submit" class="button button-primary">Run Passive Check</button>
            </form>

            <?php if ( $result ) : ?>
                <table class="widefat striped" style="margin-top:16px;max-width:780px;">
                    <thead>
                        <tr><th>Domain</th><th>DMARC (RFC 7489)</th><th>SPF (RFC 7208)</th></tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td><?php echo esc_html( $result['domain'] ); ?></td>
                            <td><code><?php echo esc_html( $result['dmarc'] ); ?></code></td>
                            <td><code><?php echo esc_html( $result['spf'] ); ?></code></td>
                        </tr>
                    </tbody>
                </table>
            <?php endif; ?>

            <hr style="margin:24px 0;" />
            <h2>Continuous Fleet Retainer Sync (Optional)</h2>
            <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                <?php wp_nonce_field( 'orbit_security_save_settings_nonce' ); ?>
                <input type="hidden" name="action" value="orbit_security_save_settings" />
                <table class="form-table">
                    <tr>
                        <th scope="row"><label for="orbit_api_url">Orbit Telemetry Endpoint</label></th>
                        <td><input type="url" id="orbit_api_url" name="orbit_api_url" class="regular-text" value="<?php echo esc_attr( $settings['api_url'] ); ?>" placeholder="https://cmfh009.github.io/Orbit-Security/audit.html" /></td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="orbit_api_key">Agency API Key</label></th>
                        <td><input type="password" id="orbit_api_key" name="orbit_api_key" class="regular-text" value="<?php echo esc_attr( $settings['api_key'] ); ?>" /></td>
                    </tr>
                </table>
                <?php submit_button( 'Save Orbit Connector Settings' ); ?>
            </form>
        </div>
        <?php
    }
}

add_action( 'plugins_loaded', array( 'Orbit_Security_MainWP_Connector', 'init' ) );
