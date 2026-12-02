<?php
/**
 * Uninstall cleanup for Orbit Security for MainWP.
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
    exit;
}

delete_option( 'orbit_security_mainwp_settings' );
