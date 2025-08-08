# -*- coding: utf8 -*-
from functools import wraps
from safeavenue.api import util
from safeavenue.api.spec import ComplexParamsSpec
from safeavenue.logic import (
    biz, error, db, constant, grouping, oneid, dpapiserv, dpserv,
    dpcommonserv, genserv, custserv, valid, fateserv, conv, miscserv, userserv,
    autoprovserv, licserv, profileserv, circleserv)
from safeavenue.logic.constant import CUSTOMER_TYPE, SENSITIVE_TARGET
from safeavenue.logic.dns import Messenger as DnsMessenger, is_entitled_to_dns_protection_feature, get_operator_vendor_feature_set
from safeavenue.logic.dnsserv import handle_updated_customer_dns_subscription
from safeavenue.logic.util import strip_phone_number
from safeavenue.util import log, security
from safeavenue.util.context import context
from safeavenue.util.tx import tx
from safeavenue.logic.util import get_function_name, noarg
from safeavenue.util.helper import DotDict
from marshmallow.exceptions import ValidationError
import copy
import json


CUSTOMER_TAGS_MAX_CHARS = 1000
ONEID_VALIDATION_ERRORS = {
    'CustomerOneIdAlreadyLinked': {
        'phone_number': 'The phone number {phone_number} is already in use.',
        'email_addr': 'The email address {email_addr} is already in use.',
        'username': 'The username {e_username} is already in use.',
    },
    'OneIdUserNotFoundDuringNameCustomer': {
        'opidp': 'Error creating customer. Username {username} has already been used and cannot be used.',
        'fsidp': 'Error creating customer. {field} {field_value} cannot be used.'
    },
}


class V3Specification(ComplexParamsSpec):
    def handle_error(self, exc_type, exc, tb):
        if isinstance(exc, error.IncompleteLicensesUpdate):
            raise err_incomplete_update

        if isinstance(exc, error.CustomerAlreadyLocked):
            raise err_customer_locked

        if isinstance(exc, error.IllegalCustomerStateAction) or isinstance(exc, error.IllegalLicenseStateAction):
            raise err_illegal_state(str(exc))

        if isinstance(exc, error.WorkerQueueFull):
            raise err_server_busy

        if isinstance(exc, security.PermissionDenied):
            raise self._err_permission_denied

        return super().handle_error(exc_type, exc, tb)


class CoreV3Specification(V3Specification):
    def check_security(self, *args, **kwargs):
        super().check_security(*args, **kwargs)
        security.check.call_api_core(context.user, context.operator)


spec = CoreV3Specification()


# HTTP 400: Errors that can be reduced from *parameters and globals alone*
def _def_err_400(*args):
    return spec.define_error(400, *args)


err_invalid_product_category = _def_err_400('invalid_product_category', 'Invalid product category provided.')
err_invalid_locale = _def_err_400('invalid_locale', 'Invalid locale format or unsupported locale.')
err_invalid_email_address = _def_err_400('invalid_email_address')
err_invalid_phone_number = _def_err_400('invalid_phone_number')
err_invalid_customer_extref = _def_err_400('invalid_customer_extref')
err_expiry_date_already_passed = _def_err_400('expiry_date_already_passed')
err_expiry_date_invalid = _def_err_400('expiry_date_invalid')
err_invalid_device_name = _def_err_400('invalid_device_name')
err_invalid_user_details = _def_err_400('invalid_user_details')
err_extref_mismatch = _def_err_400('extref_mismatch')
err_param_mismatch = _def_err_400('param_mismatch')
err_provgroup_nolonger_error = _def_err_400('provgroup_api_no_longer_supported')
err_invalid_customer_tag_label = _def_err_400('invalid_customer_tag_label')
err_invalid_customer_tag_value = _def_err_400('invalid_customer_tag_value')
err_invalid_device_type_code = _def_err_400('invalid_device_type_code')
err_invalid_delete_event_source = _def_err_400('invalid_delete_event_source')
err_incompatible_product_category = _def_err_400('incompatible_product_category', 'Given product category not match with license.')
err_invalid_product_variant = _def_err_400('invalid_product_variant')
err_missing_or_invalid_password_license_size = _def_err_400('missing_or_invalid_password_license_size',
                                                            'password_license_size must be greater than 0 when password_product_variant is provided.')
err_missing_or_invalid_unified_license_size = _def_err_400('missing_or_invalid_license_size',
                                                           'license_size or router_license_size must be greater than 0 when product_variant is provided.')
err_missing_or_invalid_router_license_size = _def_err_400('missing_or_invalid_router_license_size',
                                                          'router_license_size must be greater than 0 when product_variant is provided.')
err_multiple_product_variants_found = _def_err_400('multiple_product_variants_found')
err_no_matching_product_variant = _def_err_400('no_matching_product_variant')
err_router_misconfigured = _def_err_400('router_misconfigured')
err_default_pv_mismatches_features = _def_err_400('fallback_product_variant_mismatches_features')
err_product_variant_required = _def_err_400('product_variant_required')
err_send_sms_failed = _def_err_400('send_sms_failed')
err_not_supported = _def_err_400('not_supported')
err_merge_not_enough_license_size = _def_err_400('not_enough_license_size', 'Target customer does not have enough license size.')
err_operator_product_not_in_fate = _def_err_400('operator_product_not_in_fate')
err_product_subscription_not_found = _def_err_400('product_subscription_not_found')
err_password_privacy_feature_enabled = _def_err_400('password_privacy_feature_enabled')
err_customer_type_not_matched = _def_err_400('customer_type_not_matched')
err_moved_customer_has_router = _def_err_400('moved_customer_has_router')
err_target_customer_vpn_disabled = _def_err_400('target_customer_vpn_disabled')
err_vpn_feature_not_compatible = _def_err_400('vpn_feature_not_compatible')

INVALID_PRODUCT_LICENSE_SIZE_ERROR_MAP = {
    constant.PRODUCT_CATEGORY.UNIFIED: err_missing_or_invalid_unified_license_size,
    constant.PRODUCT_CATEGORY.PASSWORD: err_missing_or_invalid_password_license_size,
    constant.PRODUCT_CATEGORY.ROUTER: err_missing_or_invalid_router_license_size,
}


# HTTP 403: Logical or backend errors
def _def_err_403(*args):
    return spec.define_error(403, *args)


err_already_exists = spec.get_error('already_exists')
err_customer_locked = _def_err_403('customer_locked', 'Concurrent update to a customer prevented.')
err_illegal_state = _def_err_403('illegal_state')
err_sms_limit_reached = _def_err_403('sms_limit_reached', 'Maximum allowed rate of SMS sent exceeded.')
err_sms_too_long = _def_err_403('sms_too_long', 'SMS text is too long.')
err_license_limit_reached = _def_err_403('license_limit_reached')
err_customer_not_named = _def_err_403('customer_not_named')
err_product_inactive = _def_err_403('product_inactive')
err_customer_already_named = _def_err_403('customer_already_named', 'Customer is already named and cannot be renamed.')
err_naming_constraint_error = _def_err_403('naming_constraint_error')
err_new_extref_already_used = _def_err_403('extref_already_used')
err_user_already_exists = _def_err_403('user_already_exists')
err_group_user_already_exists = _def_err_403('group_user_already_exists', 'User already exists in tenant group.')
err_username_already_used = _def_err_403('username_already_used')
err_user_already_used = _def_err_403('user_already_used')
err_email_address_already_used = _def_err_403('email_address_already_used')
err_error_creating_customer = _def_err_403('error_creating_customer')
err_member_count_limit_reached = _def_err_403('member_count_limit_reached')
err_no_user_email_addr_for_welcome_email = _def_err_403('no_user_email_addr_for_welcome_email')
err_no_user_phone_number_for_welcome_sms = _def_err_403('no_user_phone_number_for_welcome_sms')
err_no_user_email_addr_for_download_email = _def_err_403('no_user_email_addr_for_download_email')
err_no_user_phone_number_for_download_sms = _def_err_403('no_user_phone_number_for_download_sms')
err_force_reset_password_unavailable = _def_err_403('force_reset_password_unavailable')
err_phone_number_already_used = _def_err_403('phone_number_already_used')
err_user_does_not_exist = _def_err_403('user_does_not_exist')
err_invalid_reserved_tag_label = _def_err_403('invalid_reserved_tag_label')
err_invalid_reserved_tag_value = _def_err_403('invalid_reserved_tag_value')
err_product_not_found = _def_err_403('product_not_found')
err_feature_disabled = _def_err_403('feature_disabled')
err_group_not_found = _def_err_403('group_not_found')
err_profile_not_found = _def_err_403('profile_not_found')
err_subscription_not_found = _def_err_403('subscription_not_found')
err_error_merging_customer = _def_err_403('error_merging_customer')
# Actually a lot of errors above should be 400, but ever since first batch of
# errors wrongly set to 403, the rest just follow. So before you add an error,
# think about the proper http status code to use.

# HTTP 404: object identified by input parameter but does not exist
err_does_not_exist = spec.get_error('does_not_exist')

# HTTP 413: request entity too large
err_payload_too_large = spec.define_error(413, 'payload_too_large', 'JSON data exceeds character length')

# HTTP 5xx
err_incomplete_update = spec.define_error(500, 'incomplete_update', 'Data is partially updated, please retry.')
err_server_busy = spec.define_error(503, 'server_busy', 'Server is busy, please try again later.')
err_batch_opi_request_failed = spec.define_error(500, 'incomplete_group_update', 'Group data is partially updated, please retry.')


def _handle_server_busy(func):

    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except error.OneIdServiceUnavailable:
            log.api_logger.error('OneIdServiceUnavailable during %s API' % get_function_name(func), exc_info=True)
            raise err_server_busy
        except error.OneIdTooManyRequests:
            log.api_logger.error('OneIdTooManyRequests during %s API' % get_function_name(func), exc_info=True)
            raise err_server_busy

    return wrapper


# ===============================================================================
# GLOBAL
# ===============================================================================
@spec.GET
def echo(p):
    p.must_match(p.has_no_other('message'))
    p.must_match(p.has('message'))
    return {'message': p.get('message', str, '')}


@spec.GET
def get_product_list(p):
    p.must_match(p.has_no_other())
    products = biz.get_products(context.operator.id,
                                include_virtual_product=False,
                                inetsec_only=True)
    return {
        'products': [{'product_code': product.product_code,
                      'device_type_code': product.device_type_code} for product in products]
    }


@spec.GET
def get_product_variants(p):
    p.must_match(p.has_no_other())
    fate_config = fateserv.get_operator_fate_config(context.operator)
    product_variants = fate_config.get('product_variants', {})
    return {'product_variants': product_variants}


@spec.POST
def send_download_email(p):
    basic_fields = ['locale', 'product_category']

    if p.has('extref'):
        basic_fields.append('extref')
    elif p.has('oneid_uuid'):
        basic_fields.append('oneid_uuid')
    else:
        basic_fields.append('email_addr')

    p.must_match(p.has_no_other(*basic_fields))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('oneid_uuid', util.to_non_empty_str))
    p.must_match(p.can_convert('oneid_uuid', util.to_uuid))
    p.must_match(p.can_convert('email_addr', util.to_non_empty_str))
    p.must_match(p.can_convert('locale', util.to_non_empty_str))

    extref = p.get('extref')
    oneid_uuid = p.get('oneid_uuid')
    email_addr = p.get('email_addr')
    locale = p.get('locale')
    product_category = p.get('product_category')

    try:
        biz.send_download_email(context.operator.id, email_addr=email_addr, product_category=product_category, locale=locale, extref=extref, oneid_uuid=oneid_uuid, allow_loginless_by_email=False)
    except error.InvalidEmailAddr:
        raise err_invalid_email_address
    except error.InvalidLocale:
        raise err_invalid_locale
    except error.InvalidProductCategory:
        raise err_invalid_product_category
    except (error.DbObjectNotFound, error.OneIdUserNotFound):
        raise err_user_does_not_exist
    except error.GroupNotFound:
        raise err_group_not_found
    except error.NoUserEmailAddrForDownloadEmail:
        raise err_no_user_email_addr_for_welcome_email


@spec.POST
def send_download_sms(p):
    basic_fields = ['locale', 'product_category']

    if p.has('extref'):
        basic_fields.append('extref')
    elif p.has('oneid_uuid'):
        basic_fields.append('oneid_uuid')
    else:
        basic_fields.append('phone_number')

    p.must_match(p.has_no_other(*basic_fields))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('oneid_uuid', util.to_non_empty_str))
    p.must_match(p.can_convert('oneid_uuid', util.to_uuid))
    p.must_match(p.can_convert('phone_number', util.to_non_empty_str))
    p.must_match(p.can_convert('locale', util.to_non_empty_str))

    extref = p.get('extref')
    oneid_uuid = p.get('oneid_uuid')
    phone_number = p.get('phone_number')
    # Add additional phone number validation
    if phone_number:
        phone_number = strip_phone_number(phone_number)
        if not phone_number:
            raise err_invalid_phone_number
    locale = p.get('locale')
    product_category = p.get('product_category')

    try:
        biz.send_download_sms(context.operator.id, phone_number=phone_number, product_category=product_category, locale=locale, extref=extref, oneid_uuid=oneid_uuid, allow_loginless_by_phone=False)
    except (error.InvalidPhoneNumber, error.MsmiInvalidPhoneNumber):
        raise err_invalid_phone_number
    except error.MsmiValueTooLong as e:
        raise err_sms_too_long(e.detail)
    except error.RateLimitReached:
        raise err_sms_limit_reached
    except error.InvalidLocale:
        raise err_invalid_locale
    except error.InvalidProductCategory:
        raise err_invalid_product_category
    except (error.DbObjectNotFound, error.OneIdUserNotFound):
        raise err_user_does_not_exist
    except error.GroupNotFound:
        raise err_group_not_found
    except error.NoUserPhoneNumberForDownloadSMS:
        raise err_no_user_phone_number_for_download_sms
    except error.MesRequestError:
        raise err_send_sms_failed


# ===============================================================================
# CUSTOMER
# ===============================================================================

@spec.POST
def send_welcome_email(p):
    p.must_match(p.has('extref'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('force_reset_password', util.to_bool))

    extref = p.get('extref')
    force_reset_password = p.get('force_reset_password', util.to_bool)

    try:
        biz.send_welcome_email(context.operator_id, extref, force_reset_password=force_reset_password)
    except error.DbObjectNotFound:
        spec.raise_db_error(['Customer'])
    except error.CustomerNotNamed:
        raise err_customer_not_named
    except error.NoUserEmailAddrForWelcomeEmail:
        raise err_no_user_email_addr_for_welcome_email


@spec.POST
def send_welcome_sms(p):
    p.must_match(p.has('extref'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('force_reset_password', util.to_bool))
    extref = p.get('extref')
    force_reset_password = p.get('force_reset_password', util.to_bool)

    try:
        biz.send_welcome_sms(context.operator_id, extref, force_reset_password=force_reset_password)
    except error.DbObjectNotFound:
        spec.raise_db_error(['Customer'])
    except error.CustomerNotNamed:
        raise err_customer_not_named
    except error.NoUserPhoneNumberForWelcomeSMS:
        raise err_no_user_phone_number_for_welcome_sms
    except error.MesRequestError:
        raise err_send_sms_failed


@spec.POST
def send_loginless_token_sms(p):
    basic_fields = ['phone_number']

    if p.has('extref'):
        basic_fields.append('extref')
    elif p.has('oneid_uuid'):
        basic_fields.append('oneid_uuid')

    if p.has('locale'):
        basic_fields.append('locale')

    if p.has('product_category'):
        basic_fields.append('product_category')

    p.must_match(p.has_no_other(*basic_fields))
    p.must_match(p.has_any('extref', 'oneid_uuid'))
    p.must_match(p.has('phone_number'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('oneid_uuid', util.to_non_empty_str))
    p.must_match(p.can_convert('oneid_uuid', util.to_uuid))
    p.must_match(p.can_convert('phone_number', util.to_non_empty_str))
    p.must_match(p.can_convert('locale', util.to_non_empty_str))
    p.must_match(p.can_convert('product_category', util.to_non_empty_str))

    extref = p.get('extref')
    oneid_uuid = p.get('oneid_uuid')
    phone_number = p.get('phone_number')
    locale = p.get('locale')
    product_category = p.get('product_category')

    try:
        biz.send_loginless_token_sms(context.operator.id, phone_number, product_category=product_category, extref=extref, oneid_uuid=oneid_uuid,
                                     locale=locale)
    except (error.InvalidPhoneNumber, error.MsmiInvalidPhoneNumber):
        raise err_invalid_phone_number
    except error.InvalidLocale:
        raise err_invalid_locale
    except (error.DbObjectNotFound, error.OneIdUserNotFound, error.OneIdInvalidUserDetails):
        raise err_user_does_not_exist
    except error.GroupNotFound:
        raise err_group_not_found
    except error.AttributionServiceNotEnabled:
        raise err_feature_disabled
    except error.InvalidProductCategory:
        raise err_invalid_product_category
    except error.MesRequestError:
        raise err_send_sms_failed


def _handle_create_update_customer_error(e):
    # Add logging for debugging purposes
    log.api_logger.error(f'Customer creation/update error: {type(e).__name__}: {str(e)}', exc_info=True)

    if isinstance(e, error.RouterMisConfigured):
        raise err_router_misconfigured(str(e))
    if isinstance(e, error.InvalidCustomerExtref):
        raise err_invalid_customer_extref
    if isinstance(e, error.DuplicateDbObject):
        spec.raise_db_error('Customer')
    if isinstance(e, error.MaxCustomerLicenseSizeExceeded):
        raise err_license_limit_reached(str(e))
    if isinstance(e, error.ExpiryDatePassed):
        raise err_expiry_date_already_passed(str(e))
    if isinstance(e, error.ExpiryDateInvalid):
        raise err_expiry_date_invalid(str(e))
    if isinstance(e, error.EntsInvalidProductVariant):
        raise err_invalid_product_variant(str(e))
    if isinstance(e, error.InvalidProductLicenseSize):
        raise INVALID_PRODUCT_LICENSE_SIZE_ERROR_MAP[e.product_category]
    if isinstance(e, error.MultipleEntsProductVariantsFound):
        raise err_multiple_product_variants_found(str(e))
    if isinstance(e, error.EntsProductVariantNotFound):
        raise err_no_matching_product_variant(str(e))
    if isinstance(e, error.DefaultPvMismatchesFeatures):
        raise err_default_pv_mismatches_features(str(e))
    if isinstance(e, error.ProductVariantRequired):
        raise err_product_variant_required(str(e))
    if isinstance(e, error.BatchOPIRequestFailed) or isinstance(e, error.EntsBatchRequestFailed):
        raise err_batch_opi_request_failed
    if isinstance(e, error.DbObjectNotFound):
        spec.raise_db_error('Customer')
    if isinstance(e, error.MinCustomerLicenseSizeExceeded):
        error_msg = 'Minimum license_size is %s (used licenses) when force_downgrade = 0.' % e.min_size
        raise err_license_limit_reached(error_msg)
    raise e


def _handle_convert_subuser_customer_error(e, p):
    username = p.get('username', util.to_non_empty_str)
    email_addr = p.get('email_addr', util.to_non_empty_str)
    phone_number = p.get('phone_number', util.to_non_empty_str)

    masked_email_addr = genserv.mask_sensitive_info(email_addr, SENSITIVE_TARGET.email_addr)
    masked_phone_number = genserv.mask_sensitive_info(phone_number, SENSITIVE_TARGET.phone_number)
    masked_username = genserv.mask_sensitive_info(username, SENSITIVE_TARGET.username)

    try:
        raise e
    except error.DbObjectNotFound:
        spec.raise_db_error('Customer')
    except error.IdpUpdateGroupQuotaError:
        raise err_incomplete_update
    except (error.OpiGroupUserAlreadyExists, error.OpiCustomerAlreadyExist):
        user_id = username or email_addr or phone_number
        masked_user_id = masked_username or masked_email_addr or masked_phone_number

        msg = 'User %r already exists in tenant group and cannot be created again.'
        err_msg = msg % user_id
        masked_err_msg = msg % masked_user_id

        err = err_group_user_already_exists(masked_err_msg)
        err.error_msg_in_resp = err_msg
        raise err


def _delete_newly_created_oneid_user(operator_id, oneid_user):
    if not oneid_user:
        return

    is_newly_created = getattr(oneid_user, 'is_newly_created', False)
    if is_newly_created:
        biz.delete_created_oneid_user(operator_id, oneid_user, deletion_source=constant.DELETE_EVENT_SOURCE.operator)


def _validate_create_customer_params(p):
    oneid_pnames = ['username', 'email_addr', 'phone_number', 'first_name', 'last_name', 'send_email', 'send_sms']
    storage_blocks_pnames = ['total_quota_blocks', 'owner_quota_blocks']
    privacy_pnames = ['privacy_license_size']
    password_pnames = ['password_license_size', 'password_product_variant']
    router_pnames = ['router_license_size']
    basic_pnames = ['extref', 'customer_type', 'license_size', 'quota_size', 'expiry_date', 'user_locale',
                    'vpn_feature', 'product_variant']
    dns_pnames = ['device_group_id']

    oneid_uuid_pnames = basic_pnames + privacy_pnames + password_pnames + storage_blocks_pnames + router_pnames + \
                        ['oneid_uuid', 'user_locale', 'send_email', 'send_sms']

    all_pnames = basic_pnames + oneid_pnames + storage_blocks_pnames + privacy_pnames + password_pnames + router_pnames + dns_pnames

    if p.has('oneid_uuid'):
        p.must_match(p.has_no_other(*oneid_uuid_pnames))
        p.must_match(p.can_convert('oneid_uuid', util.to_uuid))
    else:
        p.must_match(p.has_no_other(*all_pnames))

    p.must_match(p.has('extref'))

    if not p.has('oneid_uuid') and p.has_any(*oneid_pnames):
        # Validate name customer parameters before calling create customer
        _must_match_name_customer_params(p)

    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('customer_type', util.valid_customer_type))
    p.must_match(p.can_convert('license_size', util.to_positive_int))
    p.must_match(p.can_convert('privacy_license_size', util.to_positive_int))
    p.must_match(p.can_convert('password_license_size', util.to_positive_int))
    p.must_match(p.can_convert('router_license_size', util.to_positive_int))
    p.must_match(p.can_convert('expiry_date', util.to_date))
    p.must_match(p.can_convert('send_email', util.to_bool))
    p.must_match(p.can_convert('send_sms', util.to_bool))
    p.must_match(p.can_convert('vpn_feature', util.to_bool))
    p.must_match(p.can_convert('product_variant', util.to_non_empty_str))

    customer_type = p.get('customer_type', str, CUSTOMER_TYPE.CONTINUOUS)

    if customer_type == CUSTOMER_TYPE.PREDEFINED:
        p.must_match(p.has('expiry_date'))
    else:
        p.must_match(p.has_no('expiry_date'))

    if p.has('device_group_id'):
        p.must_match(p.within_limit('device_group_id', 1, 256))


def _validate_create_customer_license_params(
    operator,
    customer_type,
    license_size,
    privacy_license_size,
    password_license_size,
    product_variant):

    valid.validate_customer_type(customer_type)
    valid.validate_customer_license_size(license_size)
    valid.validate_customer_license_size(privacy_license_size)
    valid.validate_customer_license_size(password_license_size)

    if product_variant and not fateserv.is_product_variant_valid(operator, product_variant):
        raise error.EntsInvalidProductVariant(field='product_variant')


def _init_create_customer_tx_trace(operator, customer, skip_oneid, skip_ents, skip_email, skip_dns):
    tx_trace = miscserv.create_transaction_trace_obj(operator.id, customer.id, tx.id)

    if not (skip_oneid or skip_ents or skip_email or skip_dns):
        return tx_trace

    if skip_oneid:
        tx_trace.ups = None
        tx_trace.email = None

    if skip_ents:
        tx_trace.ents = None

    if skip_email:
        tx_trace.email = None

    if skip_dns:
        tx_trace.dns = None

    tx_trace.save()
    return tx_trace


@spec.POST
@_handle_server_busy
def create_customer(p):
    operator = context.operator
    _validate_create_customer_params(p)
    customer_type = p.get('customer_type', str, CUSTOMER_TYPE.CONTINUOUS)
    license_size = p.get('license_size', int, 0)
    privacy_license_size = p.get('privacy_license_size', int, 0)
    password_license_size = p.get('password_license_size', int, 0)
    router_license_size = p.get('router_license_size', int, 0)
    vpn_feature = p.get('vpn_feature', util.to_bool, False)
    expiry_date = p.get('expiry_date', util.to_date)
    password_product_variant = p.get('password_product_variant')
    product_variant = p.get('product_variant')
    oneid_pnames = ['username', 'email_addr', 'phone_number', 'first_name', 'last_name', 'send_email', 'send_sms']
    device_group_id = p.get('device_group_id')

    # Empty string is handled differently (than throwing exception) in this case to cater those operators that have
    # done changes with empty string for this field
    val_noarg = lambda val: noarg if not val else val
    product_variant = val_noarg(product_variant)
    password_product_variant = val_noarg(password_product_variant)

    extref = p.get('extref')
    if extref:
        extref = extref.strip()  # Remove leading/trailing whitespace
    send_email_param = p.get('send_email', util.to_bool, True)
    send_sms_param = p.get('send_sms', util.to_bool, True)

    user = None

    input_config = {
        'license_size': license_size,
        'privacy_license_size': privacy_license_size,
        'password_license_size': password_license_size,
        'router_license_size': router_license_size,
        'vpn_feature': vpn_feature,
        'password_product_variant': password_product_variant if password_product_variant else None,
        'product_variant': product_variant if product_variant else None,
        'device_group_id': device_group_id if device_group_id else None,
        'send_email': send_email_param,
        'send_sms': send_sms_param,
    }

    try:
        _validate_create_customer_license_params(
            operator=operator,
            customer_type=customer_type,
            license_size=license_size,
            privacy_license_size=privacy_license_size,
            password_license_size=password_license_size,
            product_variant=product_variant)

        db_customer = biz.create_db_customer(
                        operator.id,
                        extref,
                        customer_type=customer_type,
                        license_size=license_size,
                        privacy_license_size=privacy_license_size,
                        password_license_size=password_license_size,
                        vpn_feature=vpn_feature,
                        expiry_date=expiry_date,
                        router_license_size=router_license_size,
                        password_product_variant=password_product_variant,
                        product_variant=product_variant
                        )
    except Exception as e:
        _handle_create_update_customer_error(e)

    # add transaction trace customer
    skip_ents = not (license_size or password_license_size or router_license_size)
    create_oneid_user = p.has_any(*oneid_pnames) or p.has('oneid_uuid')
    skip_email = not (send_email_param or send_sms_param)
    vendor_feature_set = get_operator_vendor_feature_set(operator)
    send_dns = product_variant and is_entitled_to_dns_protection_feature(operator, product_variant, vendor_feature_set)
    transaction_trace = _init_create_customer_tx_trace(operator, db_customer, not create_oneid_user, skip_ents,
                                                       skip_email, not send_dns)

    # store input params
    sub = db.Subscription(
        operator_id=operator.id,
        customer=db_customer
    )
    sub.config['create_customer'] = input_config
    sub.save()

    if create_oneid_user:
        try:
            user, db_customer = _create_oneid_customer(p)
        except error.CannotAddMemberFromAnotherGroup:
            raise err_already_exists('The user is already a member of another customer')
        except Exception as e:
            biz.delete_created_customer_db(context.operator_id, extref)
            _handle_create_update_customer_error(e)

    installers_dict = user.installer_urls_dct if hasattr(user, 'installer_urls_dct') else miscserv.get_installer_urls(operator, extref)

    subuser = None if not user else custserv.get_db_subuser(operator, user.oneid_uuid)
    if subuser:
        transaction_trace.config['is_subuser_conversion'] = True
        transaction_trace.save(update_fields=['config'])

    try:
        # Concurrently create user/subscriptions in UPS, Circle and ENTS
        cust = custserv.create_customer_concurrent_create_services_resource(operator, db_customer, user,
                                                            license_size=license_size,
                                                            privacy_license_size=privacy_license_size,
                                                            password_license_size=password_license_size,
                                                            router_license_size=router_license_size,
                                                            vpn_feature=vpn_feature,
                                                            product_variant=product_variant,
                                                            password_product_variant=password_product_variant,
                                                            installer_url_dict=installers_dict)
    except Exception as e:
        biz.delete_created_customer(context.operator_id, extref)
        _delete_newly_created_oneid_user(context.operator_id, user)
        _handle_create_update_customer_error(e)

    try:
        if user:
            custserv.convert_subuser_to_customer(
                operator,
                cust,
                constant.ONEID_NAMER.API,
                user,
                deletion_source=constant.DELETE_EVENT_SOURCE.operator)

            user.converted_from_subuser = getattr(cust, 'converted_from_subuser', False)
            # This event should be force-sent regardless of `send_dp_events` flag.
            if getattr(user, 'converted_from_subuser', False) \
                    and not getattr(user, 'was_orphaned_subuser', False)\
                    and getattr(user, 'previous_group_owner', None):
                dpapiserv.send_add_or_remove_user_from_customer(
                    operator_id=context.operator_id,
                    extref=user.previous_group_owner.extref,
                    version=dpserv.COMPONENT_VERSION.v3,
                    is_removed=True,
                    subuser_uuid=user.oneid_uuid,
                    terminated_licenses=getattr(user, 'terminated_licenses', None),
                )
            # save customer's data that has been changed during convert_subuser_to_customer
            cust.save()
            # user's email_data is created in _create_oneid_customer (userserv.name_customer_register)
            userserv.send_welcome_messages(operator, cust, user)
            # add transaction trace for email/sms
            if not skip_email:
                miscserv.update_transaction_trace_field(transaction_trace, 'email', db.TransactionTrace.API_UPDATED)
    except Exception as e:
        biz.delete_created_customer(context.operator_id, extref)
        _delete_newly_created_oneid_user(context.operator_id, user)
        _handle_convert_subuser_customer_error(e, p)

    event_params = {
        'operator_name': context.operator.name,
        'extref': extref,
        'license_size': license_size,
        'privacy_license_size': privacy_license_size,
        'password_license_size': password_license_size,
        'router_license_size': router_license_size,
        'vpn_feature': vpn_feature,
        'product_variant': product_variant,
        'password_product_variant': password_product_variant,

    }
    autoprovserv.send_event('customer_created', event_params)
    # add transaction trace for autoprov event
    miscserv.update_transaction_trace_field(transaction_trace, 'autoprov', db.TransactionTrace.API_UPDATED)

    if send_dns:
        dns_msgr = DnsMessenger(operator, cust, product_variant=product_variant)
        phone_num = p.get('phone_number')
        dns_msgr.send_msg_subscription_created(device_ids=[phone_num] if phone_num else None,
                                               device_group_id=device_group_id if device_group_id else None,
                                               email=user.email_addr if user else None)

        # add transaction trace for dns event
        miscserv.update_transaction_trace_field(transaction_trace, 'dns', db.TransactionTrace.API_UPDATED)

    key = constant.INSTALLER_URL_KEY
    dpcommonserv.send_create_customer_event(
        operator_id=context.operator_id,
        extref=extref, version=dpserv.COMPONENT_VERSION.v3,
        callback_prefix=dpserv.CALLBACK_PREFIX_SOURCE.api,
        password=getattr(user, 'password', None),
        confirmation=getattr(user, 'confirmation', None),
        is_confirmed=getattr(user, 'is_confirmed', None),
        has_password=getattr(user, 'has_password', None),
        id_type=getattr(user, 'ups_id_type', None),
        installer_url=installers_dict[key.installer_url],
        privacy_installer_url=installers_dict[key.privacy_installer_url],
        password_installer_url=installers_dict[key.password_installer_url],
        router_installer_url=installers_dict[key.router_installer_url])
    
    # add transaction trace for datapipeline event
    miscserv.update_transaction_trace_field(transaction_trace, 'datapipeline', db.TransactionTrace.API_UPDATED)

    return {'customer': _get_customer_data(db_cust=cust)}


@spec.POST
@_handle_server_busy
def name_customer(p):
    base_name_customer = ['extref', 'send_email', 'send_sms', 'user_locale']
    name_with_new_account = base_name_customer + ['username', 'email_addr', 'phone_number', 'first_name', 'last_name']
    name_with_existing_account = base_name_customer + ['oneid_uuid']

    if p.has('oneid_uuid'):
        p.must_match(p.can_convert('oneid_uuid', util.to_uuid))
        p.must_match(p.has_no_other(*name_with_existing_account))
    else:
        p.must_match(p.has_no_other(*name_with_new_account))

    try:
        _name_customer(p)
    except error.CannotAddMemberFromAnotherGroup:
        raise err_user_already_exists('The user is already a member of another customer')

    extref = p.get('extref')
    if extref:
        extref = extref.strip()  # Remove leading/trailing whitespace
    return {'customer': _get_customer_data(extref)}


@spec.GET
@_handle_server_busy
def get_customer(p):
    base_criteria = ['include_licenses', 'include_subusers', 'include_tags', 'include_subscriptions', 'include_license_usage', 'include_circle_id','tenant_id']

    p.must_match(p.has_any('extref', 'oneid_uuid', 'email_address', 'phone_number', 'facebook_email_addr', 'facebook_id'))
    p.must_match(p.can_convert('include_licenses', util.to_bool))
    p.must_match(p.can_convert('include_subusers', util.to_bool))
    p.must_match(p.can_convert('include_tags', util.to_bool))
    p.must_match(p.can_convert('include_subscriptions', util.to_bool))
    p.must_match(p.can_convert('include_license_usage', util.to_bool))
    p.must_match(p.can_convert('include_circle_id', util.to_bool))

    if p.has('extref'):
        base_criteria = ['extref'] + base_criteria
    elif p.has('oneid_uuid'):
        base_criteria = ['oneid_uuid'] + base_criteria
    elif p.has('email_address'):
        base_criteria = ['email_address'] + base_criteria
    elif p.has('phone_number'):
        base_criteria = ['phone_number'] + base_criteria
    elif p.has('facebook_email_addr'):
        base_criteria = ['facebook_email_addr'] + base_criteria
    elif p.has('facebook_id'):
        base_criteria = ['facebook_id'] + base_criteria

    p.must_match(p.has_no_other(*base_criteria))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('email_address', util.to_non_empty_str))
    p.must_match(p.can_convert('oneid_uuid', util.to_non_empty_str))
    p.must_match(p.can_convert('phone_number', util.to_non_empty_str))
    p.must_match(p.can_convert('facebook_email_addr', util.to_non_empty_str))
    p.must_match(p.can_convert('facebook_id', util.to_non_empty_str))

    extref = p.get('extref')
    if extref:
        extref = extref.strip()  # Remove leading/trailing whitespace
    oneid_uuid = p.get('oneid_uuid')
    email_address = p.get('email_address')
    phone_number = p.get('phone_number')
    facebook_email_addr = p.get('facebook_email_addr')
    facebook_id = p.get('facebook_id')
    include_licenses = p.get('include_licenses', util.to_bool, False)
    include_license_usage = p.get('include_license_usage', util.to_bool, False)
    include_subusers = p.get('include_subusers', util.to_bool, False)
    include_tags = p.get('include_tags', util.to_bool, False)
    include_subscriptions = p.get('include_subscriptions', util.to_bool, False)
    include_circle_id = p.get('include_circle_id', util.to_bool, False)

    try:
        cust = biz.get_customer(context.operator.id, extref,
                                oneid_uuid=oneid_uuid,
                                email_address=email_address,
                                phone_number=phone_number,
                                facebook_email_addr=facebook_email_addr,
                                facebook_id=facebook_id,
                                fate_enabled_only=False,
                                read_only_db=True)
    except error.DbObjectNotFound:
        spec.raise_db_error('Customer')

    if not extref:
        extref = cust.extref

    data = {}
    data['customer'] = _to_customer_data(cust)

    if include_licenses:
        sec_raw_lics = miscserv.get_licenses(context.operator.id, extref, read_only_db=True, active=True,
                                             oneid_uuid=oneid_uuid)
        priv_raw_lics = miscserv.get_licenses(context.operator.id, extref, read_only_db=True, active=True,
                                              oneid_uuid=oneid_uuid, product_category=constant.PRODUCT_CATEGORY.PRIVACY)
        pwd_raw_lics = miscserv.get_licenses(context.operator.id, extref, read_only_db=True, active=True,
                                             oneid_uuid=oneid_uuid, product_category=constant.PRODUCT_CATEGORY.PASSWORD)

        all_raw_lics = sec_raw_lics + priv_raw_lics  + pwd_raw_lics
        customer = db.get_ro_db(db.Customer, operator_id=context.operator.id, extref=extref)
        license_uuids = [license.license_uuid for license in all_raw_lics]
        if include_license_usage:
            license_usage = licserv.get_license_usage(context.operator, customer, license_uuids=license_uuids)
        else:
            license_usage = licserv.get_license_usage(context.operator, customer, licenses=all_raw_lics)

        # all licenses data
        additional_license_data = licserv.get_additional_license_data(context.operator, customer, license_uuids=license_uuids, include_app_ccr=True)

        data['licenses'] = _to_licenses(sec_raw_lics, license_usage=license_usage, additional_license_data=additional_license_data)
        data['privacy_licenses'] = _to_licenses(priv_raw_lics, license_usage=license_usage, additional_license_data=additional_license_data)
        data['password_licenses'] = _to_licenses(pwd_raw_lics, license_usage=license_usage, additional_license_data=additional_license_data)

    if include_subusers:
        data['subusers'] = biz.get_customer_subusers(context.operator.id, cust['extref'])

    if include_tags:
        try:
            data['tags'] = biz.get_customer_tag(context.operator.id, extref, read_only_db=True).get('tags')
        except error.DbObjectNotFound:
            data['tags'] = {}

    if include_subscriptions:
        data['subscriptions'] = _to_subscription_data(cust['subscriptions'])
    
    if include_circle_id:
        data['circle'] = cust['circle']

    return data


@spec.POST
@_handle_server_busy
def rename_customer_extref(p):
    p.must_match(p.has_no_other('extref', 'new_extref'))
    p.must_match(p.has('extref', 'new_extref'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('new_extref', util.to_non_empty_str))

    extref = p.get('extref')
    if extref:
        extref = extref.strip()  # Remove leading/trailing whitespace
    new_extref = p.get('new_extref')

    try:
        biz.update_customer_extref(context.operator.id, extref, new_extref)
        return {'old_extref': extref, 'new_extref': new_extref}
    except error.DbObjectNotFound:
        spec.raise_db_error('Customer')
    except error.InvalidCustomerExtref:
        raise err_invalid_customer_extref('Invalid new_extref.')
    except error.RenamingIntoExistingExtref:
        raise err_already_exists('Customer with extref=%r already exists' % new_extref)
    except error.CustomerNameConstraint as e:
        raise err_naming_constraint_error(str(e))
    except error.OneIdInvalidUserDetails as e:
        raise err_new_extref_already_used(str(e))


@spec.POST
def set_customer_provisioning_group(p):
    raise err_provgroup_nolonger_error('provisioning group is nolonger supported')


@spec.GET
def get_customer_provisioning_group(p):
    raise err_provgroup_nolonger_error('provisioning group is nolonger supported')


@spec.POST
def update_customer(p):
    optional_pnames = [
        'license_size', 'privacy_license_size', 'password_license_size', 'router_license_size',
        'force_downgrade', 'customer_type', 'expiry_date',
        'quota_size', 'total_quota_blocks',
        'vpn_feature', 'password_product_variant', 'product_variant', 'ignore_customer_state',
        'device_group_id'
    ]
    all_pnames = ['extref'] + optional_pnames
    p.must_match(p.has_no_other(*all_pnames))

    # Must have extref and one or more optional parameters
    p.must_match(p.has('extref'), p.has_any(*optional_pnames))
    # customer_type must be valid
    p.must_match(p.can_convert('customer_type', util.valid_customer_type))
    # If customer_type is PREDEFINED, then expiry_date also required
    p.must_match(p.if_then(p.eq('customer_type', CUSTOMER_TYPE.PREDEFINED), p.has('expiry_date')))
    # If has expiry_date, then customer_type must be PREDEFINED
    p.must_match(p.if_then(p.has('expiry_date'), p.eq('customer_type', CUSTOMER_TYPE.PREDEFINED)))
    # If has force_downgrade, then license_size is required
    p.must_match(p.if_then(p.has('force_downgrade'), p.has_any('license_size', 'privacy_license_size',
                                                               'password_license_size', 'router_license_size')))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('expiry_date', util.to_date))
    p.must_match(p.can_convert('privacy_license_size', util.to_positive_int))
    p.must_match(p.can_convert('password_license_size', util.to_positive_int))
    p.must_match(p.can_convert('router_license_size', util.to_positive_int))
    p.must_match(p.can_convert('license_size', util.to_positive_int))
    p.must_match(p.can_convert('force_downgrade', util.to_bool))
    p.must_match(p.can_convert('vpn_feature', util.to_bool))
    p.must_match(p.can_convert('product_variant', util.to_non_empty_str))
    p.must_match(p.can_convert('ignore_customer_state', util.to_bool))

    if p.has('device_group_id'):
        p.must_match(p.within_limit('device_group_id', 1, 256))

    operator = context.operator
    operator_id = context.operator.id
    extref = p.get('extref')
    if extref:
        extref = extref.strip()  # Remove leading/trailing whitespac
    customer_type = p.get('customer_type')
    expiry_date = p.get('expiry_date', util.to_date)
    license_size = p.get('license_size', int)
    privacy_license_size = p.get('privacy_license_size', int)
    password_license_size = p.get('password_license_size', int)
    router_license_size = p.get('router_license_size', int)
    force_downgrade = p.get('force_downgrade', util.to_bool)
    vpn_feature = p.get('vpn_feature', util.to_bool)
    product_variant = p.get('product_variant')
    password_product_variant = p.get('password_product_variant')
    ignore_customer_state = p.get('ignore_customer_state', util.to_bool)

    # AP-16422: ignore_customer_state is an internal param and only these params are allowed
    ignore_state_allowed_params = ['license_size', 'vpn_feature', 'product_variant', 'password_license_size',
                                   'password_product_variant', 'force_downgrade', 'router_license_size',
                                   'privacy_license_size']
    if ignore_customer_state:
        ignore_state_allowed_params = ['extref', 'ignore_customer_state'] + ignore_state_allowed_params
        if not p.has_no_other(*ignore_state_allowed_params):
            raise err_illegal_state(f'Invalid parameters. Allowed parameters {ignore_state_allowed_params}')

    # Empty string is handled differently (than throwing exception) in this case to cater those operators that have
    # done changes with empty string for this field
    if not password_product_variant:
        password_product_variant = noarg

    try:
        # Include FATE subscriptions for Avenue 360
        before_cust = biz.get_customer(context.operator.id, extref, fate_enabled_only=False)
    except error.DbObjectNotFound:
        spec.raise_db_error('Customer')

    unified_subscription_before = before_cust['subscriptions'].get('unified')
    password_subscription_before = before_cust['subscriptions'].get('password')
    pv_before = None
    password_pv_before = None
    if unified_subscription_before:
        pv_before = unified_subscription_before.get('product_variant')
    if password_subscription_before:
        password_pv_before = password_subscription_before.get('product_variant')

    before_input = {
        'license_size_before': before_cust.license_size,
        'privacy_license_size_before': before_cust.privacy_license_size,
        'password_license_size_before': before_cust.password_license_size,
        'router_license_size_before': before_cust.router_license_size,
        'vpn_feature_before': before_cust.vpn_feature,
        'product_variant_before': pv_before,
        'password_product_variant_before': password_pv_before,
    }

    input_config = {
        'license_size': license_size if license_size is not noarg else None,
        'privacy_license_size': privacy_license_size if privacy_license_size is not noarg else None,
        'password_license_size': password_license_size if password_license_size is not noarg else None,
        'router_license_size': router_license_size if router_license_size is not noarg else None,
        'vpn_feature': vpn_feature if vpn_feature is not noarg else None,
        'product_variant': product_variant if product_variant else None,
        'password_product_variant': password_product_variant if password_product_variant else None,
    } | before_input

    customer = db.get(db.Customer, extref=extref, operator_id=operator_id)
    sub = db.get(db.Subscription, customer=customer, operator_id=operator_id)
    sub.config['update_customer'] = input_config
    sub.save(update_fields=['config'])

    prefetched_cust_subscriptions = before_cust.subscriptions
    try:
        # Extend expiry date for customer and licenses
        # At this point, we should only update the recent licenses if force_downgrade is happening
        if customer_type == CUSTOMER_TYPE.CONTINUOUS:
            biz.update_customer_type_continuous(operator_id, extref,
                                                force_downgrade=force_downgrade,
                                                privacy_license_size=privacy_license_size,
                                                password_license_size=password_license_size,
                                                license_size=license_size,
                                                router_license_size=router_license_size,
                                                prefetched_sub=prefetched_cust_subscriptions)

        elif customer_type == CUSTOMER_TYPE.PREDEFINED:
            biz.update_customer_type_predefined(operator_id, extref, expiry_date,
                                                force_downgrade=force_downgrade,
                                                privacy_license_size=privacy_license_size,
                                                password_license_size=password_license_size,
                                                license_size=license_size,
                                                router_license_size=router_license_size,
                                                prefetched_sub=prefetched_cust_subscriptions)

        # Perform operation/update license size size etc
        installer_urls = miscserv.get_installer_urls(operator, extref)
        updated_cust, db_cust = biz.update_customer(operator_id, extref,
                                                    customer_type=customer_type,
                                                    expiry_date=expiry_date,
                                                    privacy_license_size=privacy_license_size,
                                                    password_license_size=password_license_size,
                                                    license_size=license_size,
                                                    router_license_size=router_license_size,
                                                    force_downgrade=force_downgrade,
                                                    vpn_feature=vpn_feature,
                                                    terminate_lic_by_delete=True,
                                                    deletion_source=constant.DELETE_EVENT_SOURCE.operator,
                                                    product_variant=product_variant,
                                                    password_product_variant=password_product_variant,
                                                    installer_urls=installer_urls,
                                                    prefetched_sub=prefetched_cust_subscriptions,
                                                    ignore_customer_state=ignore_customer_state)

        before_router_sub = before_cust.subscriptions.get('router', {})
        updated_router_sub = updated_cust.subscriptions.get('router', {})

        unified_subscription_before = before_cust['subscriptions'].get('unified')
        password_subscription_before = before_cust['subscriptions'].get('password')
        pv_before = None
        password_pv_before = None
        if unified_subscription_before:
            pv_before = unified_subscription_before.get('product_variant')
        if password_subscription_before:
            password_pv_before = password_subscription_before.get('product_variant')

        # Send DNS subscription first before DP events or Ave360
        updated_unified_subscription = getattr(db_cust, 'unified', {})
        updated_pv = updated_unified_subscription.get('product_variant')
        device_group_id = p.get('device_group_id')
        handle_updated_customer_dns_subscription(context.operator, db_cust, pv_before, updated_pv,
                                                  device_group_id if device_group_id else None)

        dpapiserv.send_update_customer_event(
            operator_id=context.operator_id,
            extref=extref,
            version=dpserv.COMPONENT_VERSION.v3,
            privacy_license_size=privacy_license_size,
            password_license_size=password_license_size,
            security_license_size=license_size,
            router_license_size=updated_router_sub.get('license_size', router_license_size),
            vpn_feature=vpn_feature,
            customer_type=updated_cust.customer_type,
            expiry_date=updated_cust.expiry_date,
            privacy_license_size_before=before_cust.privacy_license_size,
            password_license_size_before=before_cust.password_license_size,
            security_license_size_before=before_cust.license_size,
            router_license_size_before=before_router_sub.get('license_size', 0),
            vpn_feature_before=before_cust.vpn_feature,
            customer_type_before=before_cust.customer_type,
            expiry_date_before=before_cust.expiry_date,
            terminated_licenses=getattr(updated_cust, 'terminated_licenses', None),
            **installer_urls)

        autoprov_circular_mapping = v if (v := context.request.headers.get('Autoprov-Circular-Mapping')) is not None else 'False'

        event_params = {
            'operator_name': context.operator.name,
            'extref': extref,
            'license_size': license_size,
            'privacy_license_size': privacy_license_size,
            'password_license_size': password_license_size,
            'router_license_size': router_license_size,
            'vpn_feature': vpn_feature,
            'product_variant': product_variant,
            'password_product_variant': password_product_variant,
            'autoprov_circular_mapping': autoprov_circular_mapping
        }
        event_params = event_params | before_input
        autoprovserv.send_event('customer_updated', event_params)

        return {'customer': _get_customer_data(db_cust=db_cust)}

    except Exception as e:
        _handle_create_update_customer_error(e)


@spec.POST(complex_params=['moved_customer_extrefs'])
@_handle_server_busy
def merge_customers(p):
    params = p.get(util.MergeCustomersSchema)
    target_extref = params.get('target_customer_extref')
    moved_extrefs = params.get('moved_customer_extrefs')

    if target_extref in moved_extrefs:
        raise ValidationError(f'Cannot merge {target_extref} to {target_extref}')

    try:
        results = biz.merge_customers(context.operator.id,
                                     target_extref=target_extref,
                                     moved_extrefs=moved_extrefs)
    except error.DbObjectNotFound as e:
        error_msg = f'Target customer with extref={e.attrs.get("extref")} does not exist'
        raise spec._err_does_not_exist(error_msg)
    except error.OperatorProductNotInFate as e:
        raise err_operator_product_not_in_fate(str(e))

    for r in results:
        moved_extref = r.data.get('extref')
        merged_subusers_uuids = r.get('merged_subusers_uuids', [])
        merged_security_licenses_uuids = r.get('merged_security_licenses_uuids', [])
        merged_password_licenses_uuids = r.get('merged_password_licenses_uuids', [])
        merged_privacy_licenses_uuids = r.get('merged_privacy_licenses_uuids', [])

        def _move_subusers_in_dp(subuser_uuids):
            dpapiserv.send_add_or_remove_user_from_customer(
                operator_id=context.operator_id,
                extref=moved_extref,
                version=dpserv.COMPONENT_VERSION.v3,
                is_removed=True,
                subuser_uuid=subuser_uuids,
                merge=True
            )

            dpapiserv.send_add_or_remove_user_from_customer(
                operator_id=context.operator_id,
                extref=target_extref,
                version=dpserv.COMPONENT_VERSION.v3,
                is_removed=False,
                subuser_uuid=subuser_uuids,
                merge=True
            )

        def _move_licenses_in_dp(licenses):
            dpcommonserv.send_provision_or_release_license_event(
                operator_id=context.operator.id,
                customer_extref=moved_extref,
                version=dpserv.COMPONENT_VERSION.v3,
                source=dpserv.CALLBACK_PREFIX_SOURCE.api,
                license_uuid=licenses,
                merge=True,
            )

            dpcommonserv.send_provision_or_release_license_event(
                operator_id=context.operator.id,
                customer_extref=target_extref,
                version=dpserv.COMPONENT_VERSION.v3,
                source=dpserv.CALLBACK_PREFIX_SOURCE.api,
                license_uuid=licenses,
                merge=True,
            )

        _move_subusers_in_dp(merged_subusers_uuids)
        _move_licenses_in_dp(merged_security_licenses_uuids)
        _move_licenses_in_dp(merged_password_licenses_uuids)
        _move_licenses_in_dp(merged_privacy_licenses_uuids)

    return _format_merge_results(results)


@spec.POST
def suspend_customer(p):
    p.must_match(p.has_no_other('extref'))
    p.must_match(p.has('extref'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))

    extref = p.get('extref')
    if extref:
            extref = extref.strip()  # Remove leading/trailing whitespace
    try:
        biz.suspend_customer(context.operator.id, extref)

        dpapiserv.send_suspend_or_resume_customer_event(
            operator_id=context.operator.id,
            extref=extref,
            version=dpserv.COMPONENT_VERSION.v3
        )

        return {'customer': _get_customer_data(extref)}
    except error.DbObjectNotFound:
        spec.raise_db_error('Customer')
    except error.BatchOPIRequestFailed:
        raise err_batch_opi_request_failed


@spec.POST
def resume_customer(p):
    p.must_match(p.has_no_other('extref'))
    p.must_match(p.has('extref'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))

    extref = p.get('extref')
    try:
        biz.resume_customer(context.operator.id, extref)

        dpapiserv.send_suspend_or_resume_customer_event(
            operator_id=context.operator.id,
            extref=extref,
            version=dpserv.COMPONENT_VERSION.v3
        )

        return {'customer': _get_customer_data(extref)}
    except error.DbObjectNotFound:
        spec.raise_db_error('Customer')
    except error.BatchOPIRequestFailed:
        raise err_batch_opi_request_failed


@spec.POST
@_handle_server_busy
def update_user(p):
    got_extref = p.all(p.has('extref'), p.can_convert('extref', util.to_non_empty_str))
    got_oneid_uuid = p.all(p.has('oneid_uuid'), p.can_convert('oneid_uuid', util.to_non_empty_str))

    p.must_match(p.any(got_extref, got_oneid_uuid))
    p.must_match(p.no(p.all(got_extref, got_oneid_uuid)))
    p.must_match(p.has_any('email_address', 'phone_number', 'first_name', 'last_name', 'marketing_permission', 'locale', 'username'))
    p.must_match(p.can_convert('oneid_uuid', util.to_uuid))
    p.must_match(p.can_convert('email_address', util.to_non_empty_str))
    p.must_match(p.can_convert('phone_number', util.to_non_empty_str))
    p.must_match(p.can_convert('marketing_permission', util.to_bool))
    p.must_match(p.can_convert('first_name', util.to_non_empty_str))
    p.must_match(p.can_convert('last_name', util.to_non_empty_str))
    p.must_match(p.can_convert('locale', util.to_non_empty_str))
    p.must_match(p.can_convert('username', util.to_non_empty_str))

    extref = p.get('extref')
    oneid_uuid = p.get('oneid_uuid')
    email_address = p.get('email_address')
    phone_number = p.get('phone_number')
    first_name = p.get('first_name')
    last_name = p.get('last_name')
    locale = p.get('locale')
    marketing_permission = p.get('marketing_permission', util.to_bool)
    username = p.get('username')

    try:
        biz.update_user(context.operator.id,
                        extref=extref,
                        oneid_uuid=oneid_uuid,
                        email_address=email_address,
                        phone_number=phone_number,
                        marketing_permission=marketing_permission,
                        first_name=first_name,
                        last_name=last_name,
                        locale=locale,
                        username=username)
    except (error.DbObjectNotFound, error.OneIdUserNotFound):
        raise err_user_does_not_exist()
    except (error.InvalidUserDetails, error.OneIdInvalidUserDetails) as e:
        raise err_invalid_user_details(e.oneid_error)
    except error.InvalidLocale:
        raise err_invalid_locale
    except error.OneIdPhoneNumberAlreadyUsed as e:
        raise err_phone_number_already_used(str(e))
    except error.OneIdEmailAlreadyUsed as e:
        raise err_email_address_already_used(str(e))
    except error.OneIdUserIsNotAvailable as e:
        raise err_username_already_used(str(e))


@spec.POST
@_handle_server_busy
def delete_user_info(p):

    has_extref = p.all(p.has('extref'), p.can_convert('extref', util.to_non_empty_str))
    has_oneid_uuid = p.all(p.has('oneid_uuid'), p.can_convert('oneid_uuid', util.to_non_empty_str))

    p.must_match(p.any(has_extref, has_oneid_uuid))
    p.must_match(p.no(p.all(has_extref, has_oneid_uuid)))
    p.must_match(p.has('phone_number'))
    p.must_match(p.can_convert('oneid_uuid', util.to_uuid))
    p.must_match(p.can_convert('phone_number', util.to_non_empty_str))

    extref = p.get('extref')
    oneid_uuid = p.get('oneid_uuid')
    phone_number = p.get('phone_number')

    try:
        biz.delete_user_info(context.operator.id,
                             extref=extref,
                             oneid_uuid=oneid_uuid,
                             phone_number=phone_number)
    except (error.DbObjectNotFound, error.OneIdUserNotFound, error.OneIdInvalidUserDetails):
        raise err_does_not_exist('The user does not exist')
    except error.OneIdParamMismatch:
        raise err_does_not_exist('Phone number given in API parameters does not match phone number on record.')


@spec.POST
@_handle_server_busy
def delete_user(p):
    p.must_match(p.has_no_other('extref', 'oneid_uuid', 'source', 'include_subusers'))

    got_extref = p.all(p.has('extref'), p.can_convert('extref', util.to_non_empty_str))
    got_oneid_uuid = p.all(p.has('oneid_uuid'), p.can_convert('oneid_uuid', util.to_non_empty_str))

    p.must_match(p.any(got_extref, got_oneid_uuid))
    p.must_match(p.no(p.all(got_extref, got_oneid_uuid)))
    p.must_match(p.can_convert('source', util.to_non_empty_str))
    p.must_match(p.can_convert('include_subusers', util.to_bool))

    extref = p.get('extref')
    oneid_uuid = p.get('oneid_uuid')
    deletion_source = p.get('source', util.to_non_empty_str, constant.DELETE_EVENT_SOURCE.operator)
    include_subusers = p.get('include_subusers', util.to_bool, False)

    if oneid_uuid:
        p.must_match(p.can_convert('oneid_uuid', util.to_uuid))

    try:
        biz.delete_user(
            context.operator.id,
            extref=extref,
            oneid_uuid=oneid_uuid,
            deletion_source=deletion_source,
            include_subusers=include_subusers)

    except (error.DbObjectNotFound, error.OneIdUserNotFound, error.OneIdInvalidUserDetails):
        raise err_user_does_not_exist()
    except error.UserNotMember:
        raise err_does_not_exist('The user is not a member of the group')
    except error.OneIdInvalidDeleteSourceValue as e:
        raise err_invalid_delete_event_source(str(e))
    except (error.IncompleteUserDelete, error.IdpUpdateGroupQuotaError):
        raise err_batch_opi_request_failed


# ===============================================================================
# GROUPING
# ===============================================================================

@spec.POST
@_handle_server_busy
def create_user(p):
    all_params = ['username', 'email_addr', 'phone_number', 'first_name', 'last_name', 'locale']

    if oneid.is_using_op_idp(context.operator):
        all_params.append('extref')

    p.must_match(p.has_no_other(*all_params))

    mandatory_params = ['first_name']

    if oneid.is_using_op_idp(context.operator):
        mandatory_params.append('extref')

    if oneid.is_using_fs_idp(context.operator):
        p.must_match(p.has_any('email_addr', 'phone_number'))

    p.must_match(p.has(*mandatory_params))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('username', util.to_non_empty_str))
    p.must_match(p.can_convert('email_addr', util.to_non_empty_str))
    p.must_match(p.can_convert('phone_number', util.to_non_empty_str))
    p.must_match(p.can_convert('first_name', util.to_non_empty_str))
    p.must_match(p.can_convert('last_name', util.to_non_empty_str))
    kwargs = {
        'extref': p.get('extref'),
        'username': p.get('username'),
        'email_addr': p.get('email_addr'),
        'phone_number': p.get('phone_number'),
        'first_name': p.get('first_name'),
        'last_name': p.get('last_name'),
        'locale': p.get('locale')
    }

    try:
        user = biz.create_user(context.operator_id, **kwargs)
    except error.UserCreationConstraint as e:
        raise err_naming_constraint_error(str(e))
    except error.OneIdUserIsNotAvailable:
        raise err_already_exists('The user already exist and cannot be created again')
    except error.InvalidUserDetails as e:
        raise err_invalid_user_details(e.oneid_error)
    except error.OneIdUserReservedByAffiliateOperator as e:
        raise err_group_user_already_exists('The user already exists in tenant group and cannot be created again.')
    except error.InvalidLocale:
        raise err_invalid_locale
    except error.OneIdPhoneNumberAlreadyUsed as e:
        raise err_phone_number_already_used(str(e))
    except error.OneIdEmailAlreadyUsed as e:
        raise err_email_address_already_used(str(e))

    return {'oneid_uuid': user.oneid_uuid}


@spec.GET
@_handle_server_busy
def get_user(p):
    p.must_match(p.has_any('oneid_extref', 'oneid_uuid', 'email_addr', 'phone_number', 'facebook_email_addr', 'facebook_id', 'username'))

    p.must_match(p.can_convert('oneid_extref', util.to_non_empty_str))
    p.must_match(p.can_convert('oneid_uuid', util.to_non_empty_str))
    p.must_match(p.can_convert('email_addr', util.to_non_empty_str))
    p.must_match(p.can_convert('phone_number', util.to_non_empty_str))
    p.must_match(p.can_convert('facebook_email_addr', util.to_non_empty_str))
    p.must_match(p.can_convert('facebook_id', util.to_non_empty_str))
    p.must_match(p.can_convert('username', util.to_non_empty_str))

    extref = p.get('oneid_extref')
    oneid_uuid = p.get('oneid_uuid')
    email_addr = p.get('email_addr')
    phone_number = p.get('phone_number')
    facebook_email_addr = p.get('facebook_email_addr')
    facebook_id = p.get('facebook_id')
    username = p.get('username')

    if extref:
        p.must_match(p.has_no_other('oneid_extref'))

    if oneid_uuid:
        p.must_match(p.has_no_other('oneid_uuid'))
        p.must_match(p.can_convert('oneid_uuid', util.to_uuid))

    if email_addr:
        p.must_match(p.has_no_other('email_addr'))

    if phone_number:
        p.must_match(p.has_no_other('phone_number'))

    if facebook_email_addr:
        p.must_match(p.has_no_other('facebook_email_addr'))

    if facebook_id:
        p.must_match(p.has_no_other('facebook_id'))

    if username:
        p.must_match(p.has_no_other('username'))

    try:
        return biz.get_user(context.operator_id,
                            oneid_uuid=oneid_uuid,
                            email_addr=email_addr,
                            phone_number=phone_number,
                            extref=extref,
                            facebook_email_addr=facebook_email_addr,
                            facebook_id=facebook_id,
                            username=username)
    except error.OneIdUserNotFound:
        raise err_does_not_exist('The user does not exist')
    except error.OneIdInvalidUserDetails as e:
        raise err_invalid_user_details(str(e))


@spec.POST
@_handle_server_busy
def add_user_to_customer(p):
    p.must_match(p.has_no_other('user_extref', 'user_oneid_uuid', 'customer_extref', 'send_email', 'send_sms', 'force_reset_password'))

    # Can only has either user_extref or user_oneid_uuid
    got_user_extref = p.all(p.has('user_extref'), p.can_convert('user_extref', util.to_non_empty_str))
    got_user_oneid_uuid = p.all(p.has('user_oneid_uuid'), p.can_convert('user_oneid_uuid', util.to_non_empty_str))
    p.must_match(p.any(got_user_extref, got_user_oneid_uuid))
    p.must_match(p.no(p.all(got_user_extref, got_user_oneid_uuid)))

    p.must_match(p.can_convert('user_oneid_uuid', util.to_uuid))
    p.must_match(p.has('customer_extref'))
    p.must_match(p.can_convert('customer_extref', util.to_non_empty_str))
    p.must_match(p.can_convert('send_email', util.to_bool))
    p.must_match(p.can_convert('send_sms', util.to_bool))
    p.must_match(p.can_convert('force_reset_password', util.to_bool))

    force_reset_password = p.get('force_reset_password', util.to_bool)

    if force_reset_password:
        p.must_match(p.any(p.has('send_email'), p.has('send_sms')))
        p.must_match(p.any(p.eq('send_email', '1'), p.eq('send_sms', '1')))

    user_extref = p.get('user_extref')
    user_oneid_uuid = p.get('user_oneid_uuid')
    customer_extref = p.get('customer_extref')
    send_email = p.get('send_email', util.to_bool)
    send_sms = p.get('send_sms', util.to_bool)

    try:
        result = biz.add_user_to_customer(
            context.operator_id,
            user_extref=user_extref,
            user_oneid_uuid=user_oneid_uuid,
            customer_extref=customer_extref,
            send_email=send_email,
            send_sms=send_sms,
            force_reset_password=force_reset_password)

        dpapiserv.send_add_or_remove_user_from_customer(
            operator_id=context.operator_id,
            extref=customer_extref,
            version=dpserv.COMPONENT_VERSION.v3,
            is_removed=False,
            subuser_uuid=result.user.oneid_uuid,
            password=getattr(result.user, 'password', None),
            confirmation=getattr(result.user, 'confirmation', None),
            is_confirmed=getattr(result.user, 'is_confirmed', None),
            has_password=getattr(result.user, 'has_password', None),
        )
    except error.OneIdUserNotFound:
        raise err_does_not_exist('The user does not exist')
    except error.DbObjectNotFound:
        spec.raise_db_error('Customer')
    except error.CustomerNotNamed:
        raise err_customer_not_named('The customer must be named to add a user')
    except error.MemberIsAlreadyAdded:
        raise err_already_exists('The user is already added to the customer')
    except error.CannotAddMemberFromAnotherGroup:
        raise err_already_exists('The user is already added to another customer')
    except error.MemberCountReachLimit as e:
        raise err_member_count_limit_reached(str(e))
    except error.NoUserEmailAddrForWelcomeEmail as e:
        raise err_no_user_email_addr_for_welcome_email(str(e))
    except error.NoUserPhoneNumberForWelcomeSMS as e:
        raise err_no_user_phone_number_for_welcome_sms(str(e))
    except (error.MesRequestError, error.MesFailedToFetchAccessToken):
        biz.unlink_member(context.operator_id, customer_extref, user_oneid_uuid=user_oneid_uuid, user_extref=user_extref)
        raise


@spec.POST
@_handle_server_busy
def remove_user_from_customer(p):
    p.must_match(p.has_no_other('user_extref', 'user_oneid_uuid', 'customer_extref'))

    # Can only has either user_extref or user_oneid_uuid
    got_user_extref = p.all(p.has('user_extref'), p.can_convert('user_extref', util.to_non_empty_str))
    got_user_oneid_uuid = p.all(p.has('user_oneid_uuid'), p.can_convert('user_oneid_uuid', util.to_non_empty_str))
    p.must_match(p.any(got_user_extref, got_user_oneid_uuid))
    p.must_match(p.no(p.all(got_user_extref, got_user_oneid_uuid)))

    p.must_match(p.has('customer_extref'))
    p.must_match(p.can_convert('user_oneid_uuid', util.to_uuid))
    p.must_match(p.can_convert('customer_extref', util.to_non_empty_str))

    user_extref = p.get('user_extref')
    user_oneid_uuid = p.get('user_oneid_uuid')
    customer_extref = p.get('customer_extref')

    try:
        result = biz.remove_user_from_customer(
            context.operator_id,
            user_extref=user_extref,
            user_oneid_uuid=user_oneid_uuid,
            customer_extref=customer_extref)

        dpapiserv.send_add_or_remove_user_from_customer(
            operator_id=context.operator_id,
            extref=customer_extref,
            version=dpserv.COMPONENT_VERSION.v3,
            is_removed=True,
            subuser_uuid=result.user.oneid_uuid,
            terminated_licenses=result.terminated_licenses

        )
    except error.OneIdUserNotFound:
        raise err_does_not_exist('The user does not exist')
    except error.DbObjectNotFound:
        spec.raise_db_error('Customer')
    except error.CustomerNotNamed:
        raise err_customer_not_named('The customer is not named, no subuser to remove')
    except error.UserNotMember:
        raise err_does_not_exist('The user is not a member of the customer')
    except error.IdpUpdateGroupQuotaError:
        raise err_incomplete_update

# ===============================================================================
# SESSION
# ===============================================================================

@spec.POST
def get_customer_session(p):
    p.must_match(p.has_no_other('extref', 'token', 'locale'))
    p.must_match(p.has('extref'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))

    extref = p.get('extref')
    token = p.get('token')
    locale = p.get('locale')
    try:
        session = biz.get_or_create_customer_session(context.operator_id, extref, token,
                                                     iframe_version=_v3_or_v3f(),
                                                     locale=locale)
    except error.DbObjectNotFound:
        spec.raise_db_error('Customer')
    except error.InvalidLocale:
        raise err_invalid_locale

    return {
        'customer_session': {
            'token': session.token,
            'browsed': bool(session.browser_session),
            'url': session.url,
        }
    }


@spec.POST
def delete_customer_session(p):
    p.must_match(p.has_no_other('extref', 'token'))
    p.must_match(p.has('extref'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))

    extref = p.get('extref')
    token = p.get('token')
    try:
        biz.delete_customer_session(context.operator_id, extref, token,
                                    iframe_version=_v3_or_v3f())
    except error.DbObjectNotFound:
        spec.raise_db_error('Customer')
    except error.CustomerSessionNotFound as e:
        raise err_does_not_exist(str(e))


# ===============================================================================
# LICENSE
# ===============================================================================

@spec.POST
def provision_license(p):
    p.must_match(p.has_no_other('extref', 'product_code', 'device_name', 'product_category'))
    p.must_match(p.has('extref', 'product_code'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('product_code', util.to_non_empty_str))
    p.must_match(p.can_convert('device_name', util.to_non_empty_str))
    p.must_match(p.can_convert('product_category', util.to_non_empty_str))

    extref = p.get('extref')
    product_code = p.get('product_code')
    device_name = p.get('device_name')
    product_category = p.get('product_category')
    
    if not product_category:
        product_category = constant.PRODUCT_CATEGORY.SECURITY
    elif product_category not in (constant.PRODUCT_CATEGORY.SECURITY, constant.PRODUCT_CATEGORY.UNIFIED):
        raise err_invalid_product_category

    try:
        license = biz.provision_license_with_device(context.operator.id, extref, product_code, device_name,
                                                    product_category=product_category)

        if not license.get('provision_license_skipped', False):
            dpcommonserv.send_provision_or_release_license_event(
                operator_id=context.operator.id,
                customer_extref=extref,
                version=dpserv.COMPONENT_VERSION.v3,
                source=dpserv.CALLBACK_PREFIX_SOURCE.api,
                license_uuid=license.license_uuid,
            )

        return {'license': _to_license_data(license)}
    except error.DbObjectNotFound:
        spec.raise_db_error(['Customer', 'Product'])
    except error.InvalidDeviceName:
        raise err_invalid_device_name
    except error.CustomerNotNamed:
        raise err_customer_not_named('Customer must be named to provision license for product %r' % product_code)
    except error.ZeroRemainingLicenseSize:
        raise err_license_limit_reached('Remaining license size is 0.')


@spec.POST
def terminate_license(p):
    p.must_match(p.has_no_other('extref', 'license_uuid', 'product_category'))
    p.must_match(p.has('extref', 'license_uuid'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('license_uuid', util.to_non_empty_str))

    extref = p.get('extref')
    license_uuid = p.get('license_uuid')
    product_category = p.get('product_category', util.to_non_empty_str, constant.PRODUCT_CATEGORY.SECURITY)

    try:
        biz.terminate_license(context.operator.id, extref, license_uuid, product_category=product_category,
                              terminate_by_delete=True, deletion_source=constant.DELETE_EVENT_SOURCE.operator)
        # Not returning license data because terminated license is not visible to client

        dpcommonserv.send_provision_or_release_license_event(
            operator_id=context.operator.id,
            customer_extref=extref,
            version=dpserv.COMPONENT_VERSION.v3,
            source=dpserv.CALLBACK_PREFIX_SOURCE.api,
            license_uuid=license_uuid,
        )

    except error.DbObjectNotFound:
        spec.raise_db_error(['Customer', 'License'])
    except error.InvalidProductCategory:
        raise err_invalid_product_category
    except error.IncompatibleLicenseAndProductCategory:
        raise err_incompatible_product_category


# ===============================================================================
# DEVICE
# ===============================================================================
@spec.POST
def rename_device(p):
    p.must_match(p.has_no_other('extref', 'license_uuid', 'device_name'))
    p.must_match(p.has('extref', 'license_uuid', 'device_name'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('license_uuid', util.to_non_empty_str))
    p.must_match(p.can_convert('device_name', util.to_non_empty_str))

    extref = p.get('extref')
    license_uuid = p.get('license_uuid')
    device_name = p.get('device_name')

    try:
        # Device name does NOT need to be unique v3 onwards
        customer = biz.get_customer(context.operator.id, extref, include_fate_subs=False)
        license = biz.get_license(context.operator.id, extref, license_uuid)

        if license.subuser_uuid:
            uuid = license.subuser_uuid
        else:
            uuid = customer['oneid_uuid']

        if uuid and not license.status == constant.LICENSE_STATUS.TERMINATED:
            group = grouping.group_as(context.operator, customer['extref'], uuid)
            group.rename_device(license.device_uuid, device_name, license_uuid)
        else:
            biz.update_device_name_by_license(context.operator.id, extref, license_uuid, device_name, unique_name=False)
    except error.DbObjectNotFound:
        spec.raise_db_error(['Customer', 'License'])
    except error.InvalidDeviceName:
        raise err_invalid_device_name


# ===============================================================================
# STORAGE
# ===============================================================================
@spec.POST
def update_user_quota_blocks(p):
    pass


# ===============================================================================
# Tagging
# ===============================================================================

@spec.POST
def set_customer_tag(p):
    _must_match_set_customer_tag_fields(p)
    extref = p.get('extref')
    label = p.get('label')
    value = p.get('value')
    free_form = p.get('free_form', util.to_bool, True)

    # To use schema, replace the code above (including _must_match_set_customer_tag_fields) with:
    #
    #     params = p.get(util.SetCustomerTagParamsSchema)
    #     extref = params['extref']
    #     label = params['label']
    #     value = params['value']
    #     free_form = params['free_form']
    #
    # See safeavenue.api.util:SetCustomerTagParamsSchema for how to define a
    # proper schema

    try:
        biz.set_customer_tag(context.operator.id, extref, label, value, free_form)
        dpapiserv.send_set_customer_tag_event(context.operator.id, extref, dpserv.COMPONENT_VERSION.v3)
    except error.DbObjectNotFound:
        spec.raise_db_error(['Customer'])
    except error.DuplicateDbObject:
        raise err_already_exists()
    except error.InvalidCustomerTagLabel:
        raise err_invalid_customer_tag_label()
    except error.InvalidCustomerTagValue:
        raise err_invalid_customer_tag_value()
    except error.InvalidReservedTagLabel as e:
        raise err_invalid_reserved_tag_label(e)
    except error.InvalidReservedTagValue as e:
        raise err_invalid_reserved_tag_value(e)


@spec.GET
def get_customer_tag(p):
    p.must_match(p.has_any('extref', 'oneid_uuid', 'license_key', 'license_identifier', 'app_client_uuid'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('oneid_uuid', util.to_non_empty_str))
    p.must_match(p.can_convert('license_key', util.to_non_empty_str))
    p.must_match(p.can_convert('label', util.to_non_empty_str))
    p.must_match(p.can_convert('license_identifier', util.to_non_empty_str))
    p.must_match(p.can_convert('app_client_uuid', util.to_non_empty_str))

    extref = p.get('extref')
    oneid_uuid = p.get('oneid_uuid')
    license_key = p.get('license_key')
    label = p.get('label')
    license_identifier = p.get('license_identifier')
    app_client_uuid = p.get('app_client_uuid')
    search_by = None

    if extref:
        search_by = 'extref'
    elif oneid_uuid:
        search_by = 'oneid_uuid'
        p.must_match(p.can_convert('oneid_uuid', util.to_uuid))
    elif license_key:
        search_by = 'license_key'
        if str(license_key).upper() == constant.DUMMY_LICENSE_KEY:
            raise err_not_supported('Dummy key is not supported.')
    elif license_identifier:
        search_by = 'license_identifier'
    elif app_client_uuid:
        search_by = 'app_client_uuid'

    if label:
        p.must_match(p.has_no_other(search_by, 'label'))
    else:
        p.must_match(p.has_no_other(search_by))

    result = {}

    try:
        result = biz.get_customer_tag(context.operator.id,
                                      extref=extref,
                                      oneid_uuid=oneid_uuid,
                                      license_key=license_key,
                                      label=label,
                                      license_identifier=license_identifier,
                                      app_client_uuid=app_client_uuid,
                                      read_only_db=True)
        return result
    except error.DbObjectNotFound:
        spec.raise_db_error(['Customer', 'License', 'Client', 'Tag'])
    except error.NotSupported as e:
        raise err_not_supported(e.details)
    except (error.CCRInvalidClientUUID, error.InvalidDeviceType):
        raise err_param_mismatch(f'{search_by!r} does not belong to the application client.')


@spec.POST
def delete_customer_tag(p):
    _must_match_delete_customer_tag_fields(p)
    extref = p.get('extref')
    label = p.get('label')
    value = p.get('value')

    # To use schema, replace the code above (including _must_match_delete_customer_tag_fields) with:
    #
    #     params = p.get(util.DeleteCustomerTagParamsSchema)
    #     extref = params['extref']
    #     label = params['label']
    #     value = params.get('value')
    #
    # See safeavenue.api.util:DeleteCustomerTagParamsSchema for how to define a
    # working schema

    try:
        return biz.delete_customer_tag(context.operator.id, extref, label, value)
    except error.DbObjectNotFound:
        spec.raise_db_error(['Customer', 'Tag'])


@spec.POST
def batch_set_customer_tag(p):
    # XXX: batch_set_customer_tag() was created before JSON API support is available,
    # which is why tags parameter type is JSON string for application/www-form-urlencoded
    # but object for application/json.
    # If you need to create new API with complex schema, PLEASE DO NOT FOLLOW
    # this function as example. If API v3 specification can be changed, we could
    # rewrite almost all the parameter validation here with just a single line:
    #
    #     params = p.get(util.BatchSetCustomerTagParamsSchema)
    #
    # See safeavenue.api.util:BatchSetCustomerTagParamsSchema for how to define
    # a working schema.

    def map_error(err):
        if isinstance(err, error.InvalidCustomerTagLabel):
            return err_invalid_customer_tag_label()
        elif isinstance(err, error.InvalidCustomerTagValue):
            return err_invalid_customer_tag_value()
        elif isinstance(err, error.InvalidReservedTagLabel):
            return err_invalid_reserved_tag_label(err)
        elif isinstance(err, error.InvalidReservedTagValue):
            return err_invalid_reserved_tag_value(err)

        return err

    def validate_set_tag_fields(p):
        _must_match_set_customer_tag_fields(p, validate_extref=False)

    p.must_match(p.has_no_other('extref', 'tags'))
    p.must_match(p.has('extref'))
    p.must_match(p.has('tags'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))

    extref = p.get('extref')

    if util.is_json_request(context.request):
        tags = p.get(util.PartialBatchSetCustomerTagParamsSchema)['tags']
    else:
        p.must_match(p.can_convert('tags', util.to_list_of_dicts))
        tags = p.get('tags', util.to_list_of_dicts)

    _validate_cust_tags_limit(tags)

    db_tags, validation_errors = _validate_and_get_valid_custtags(tags, validate_set_tag_fields)

    db_results = []
    if db_tags:
        try:
            db_results = biz.batch_set_customer_tag(context.operator.id, extref, db_tags)

            any_tag_updated = [r for r in db_results if r.ok]
            if any_tag_updated:
                dpapiserv.send_set_customer_tag_event(context.operator.id, extref, dpserv.COMPONENT_VERSION.v3)
        except error.DbObjectNotFound:
            spec.raise_db_error(['Customer'])

    return _to_batch_custtag_results(db_results, validation_errors, map_error)


@spec.POST
def batch_delete_customer_tag(p):
    # XXX: batch_delete_customer_tag() was created before JSON API support is available,
    # which is why tags parameter type is JSON string for application/www-form-urlencoded
    # but object for application/json.
    # If you need to create new API with complex schema, PLEASE DO NOT FOLLOW
    # this function as example. If API v3 specification can be changed, we could
    # rewrite almost all the parameter validation here with just a single line:
    #
    #     params = p.get(util.BatchDeleteCustomerTagParamsSchema)
    #
    # See safeavenue.api.util:BatchDeleteCustomerTagParamsSchema for how to define
    # a proper schema.

    def map_error(err):
        if isinstance(err, error.DbObjectNotFound):
            return err_does_not_exist('Tag does not exist')

        return err

    def validate_delete_tag_fields(p):
        _must_match_delete_customer_tag_fields(p, validate_extref=False)

    p.must_match(p.has_no_other('extref', 'tags'))
    p.must_match(p.has('extref'))
    p.must_match(p.has('tags'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))

    extref = p.get('extref')

    if util.is_json_request(context.request):
        tags = p.get(util.PartialBatchDeleteCustomerTagParamsSchema)['tags']
    else:
        p.must_match(p.can_convert('tags', util.to_list_of_dicts))
        tags = p.get('tags', util.to_list_of_dicts)

    _validate_cust_tags_limit(tags)

    db_tags, validation_errors = _validate_and_get_valid_custtags(tags, validate_delete_tag_fields)

    db_results = []
    if db_tags:
        try:
            db_results = biz.batch_delete_customer_tag(context.operator.id, extref, db_tags)
        except error.DbObjectNotFound:
            spec.raise_db_error(['Customer'])

    return _to_batch_custtag_results(db_results, validation_errors, map_error)


@spec.POST
def get_loginless_installer(p):
    basic_fields = ['device_type_code', 'product_category', 'locale']

    p.must_match(p.has_any('extref', 'oneid_uuid'))

    if p.has('extref'):
        p.must_match(p.has_no_other(*(basic_fields + ['extref'])))
    elif p.has('oneid_uuid'):
        p.must_match(p.has_no_other(*(basic_fields + ['oneid_uuid'])))

    p.must_match(p.has('device_type_code'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('device_type_code', util.to_non_empty_str))
    p.must_match(p.can_convert('oneid_uuid', util.to_uuid))
    p.must_match(p.can_convert('locale', util.to_non_empty_str))

    extref = p.get('extref', util.to_non_empty_str)
    device_type_code = p.get('device_type_code', util.to_non_empty_str)
    product_category = p.get('product_category')
    oneid_uuid = p.get('oneid_uuid', util.to_uuid, None)
    locale = p.get('locale', util.to_non_empty_str, context.operator.default_locale)

    if not product_category:
        product_category = constant.PRODUCT_CATEGORY.SECURITY

    try:
        valid.validate_installer_product_category(product_category)
        return biz.get_loginless_installer(context.operator_id, device_type_code,
                                           product_category=product_category,
                                           extref=extref,
                                           oneid_uuid=oneid_uuid,
                                           locale=locale)
    except error.InvalidDeviceType:
        raise err_invalid_device_type_code
    except error.ProductNotFound:
        raise err_product_not_found
    except (error.OneIdUserNotFound, error.GroupNotFound):
        raise err_does_not_exist('The user does not exist')
    except error.InvalidLocale:
        raise err_invalid_locale
    except error.AttributionServiceNotEnabled:
        raise err_feature_disabled
    except error.InvalidProductCategory:
        raise err_invalid_product_category


@spec.POST
def get_loginless_download_url(p):
    basic_fields = ['product_category', 'include_tracking', 'referrer']

    p.must_match(p.has_any('extref', 'oneid_uuid'))

    if p.has('extref'):
        p.must_match(p.has_no_other(*(basic_fields + ['extref'])))
    elif p.has('oneid_uuid'):
        p.must_match(p.has_no_other(*(basic_fields + ['oneid_uuid'])))

    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('oneid_uuid', util.to_uuid))
    p.must_match(p.can_convert('include_tracking', util.to_bool))

    include_tracking = p.get('include_tracking', util.to_bool)

    if include_tracking:
        p.must_match(p.has('referrer'))
        p.must_match(p.can_convert('referrer', util.valid_referrer))

    extref = p.get('extref', util.to_non_empty_str)
    oneid_uuid = p.get('oneid_uuid', util.to_uuid, None)
    referrer = p.get('referrer', None)
    product_category = p.get('product_category')

    if not product_category:
        product_category = constant.PRODUCT_CATEGORY.SECURITY

    try:
        valid.validate_installer_product_category(product_category)
        return biz.get_loginless_download_url(context.operator_id,
                                              include_tracking=include_tracking,
                                              referrer=referrer,
                                              extref=extref,
                                              oneid_uuid=oneid_uuid,
                                              product_category=product_category)
    except (error.OneIdUserNotFound, error.GroupNotFound, error.DbObjectNotFound):
        raise err_does_not_exist('The user does not exist')
    except error.InvalidProductCategory:
        raise err_invalid_product_category


# ===============================================================================
# SENSE API
# ===============================================================================


@spec.POST
@_handle_server_busy
def provision_router(p):
    # For new API, please use schema to validate parameters like in service_v3_router,
    # do not follow this function and use p.must_match() to validate parameters.
    p.must_match(p.has_no_other('extref', 'oneid_uuid', 'email_addr', 'phone_number', 'send_email', 'send_sms',
                                'locale'))

    # Can only have either extref or oneid_uuid
    has_extref = p.all(p.has('extref'), p.can_convert('extref', util.to_non_empty_str))
    has_oneid_uuid = p.all(p.has('oneid_uuid'), p.can_convert('oneid_uuid', util.to_uuid))
    p.must_match(p.any(has_extref, has_oneid_uuid))
    p.must_match(p.no(p.all(has_extref, has_oneid_uuid)))

    if bool(p.has('send_email')) and p.eq('send_email', '1'):
        p.must_match(p.has('email_addr'))

    if bool(p.has('send_sms')) and p.eq('send_sms', '1'):
        p.must_match(p.has('phone_number'))

    has_email = bool(p.has('email_addr'))
    if has_email:
        p.must_match(p.can_convert('email_addr', util.to_non_empty_str))
        p.must_match(p.can_convert('send_email', util.to_bool))

    has_phone_number = bool(p.has('phone_number'))
    if has_phone_number:
        p.must_match(p.can_convert('phone_number', util.to_non_empty_str))
        p.must_match(p.can_convert('send_sms', util.to_bool))

    if bool(p.has('locale')):
        p.must_match(p.can_convert('locale', util.to_non_empty_str))

    extref = p.get('extref', util.to_non_empty_str)
    oneid_uuid = p.get('oneid_uuid', util.to_uuid, None)
    email_addr = p.get('email_addr', util.to_non_empty_str)
    phone_number = p.get('phone_number', util.to_non_empty_str)
    locale = p.get('locale', util.to_non_empty_str)
    send_email = p.get('send_email', util.to_bool, True) if has_email else False
    send_sms = p.get('send_sms', util.to_bool, True) if has_phone_number else False

    try:
        router_info = biz.provision_router(context.operator_id, extref=extref, oneid_uuid=oneid_uuid, email_addr=email_addr,
                                    phone_number=phone_number, locale=locale, send_email=send_email, send_sms=send_sms)
        email_sent = (email_addr and send_email)
        if oneid_uuid:
            operator = genserv.get_active_operator(id=context.operator_id)
            customer = custserv.get_customer(operator, oneid_uuid=oneid_uuid)
            extref = customer.extref
        dpapiserv.send_provision_router_event(context.operator_id, customer_extref=extref,
                version=dpserv.COMPONENT_VERSION.v3, source=dpserv.CALLBACK_PREFIX_SOURCE.api,
                email_sent=email_sent, download_url=router_info.get('download_url'))

        return router_info

    except (error.DbObjectNotFound, error.OneIdUserNotFound):
        spec.raise_db_error(['Customer'])
    except error.CustomerNotNamed:
        raise err_customer_not_named('Customer must be named to provision router')
    except error.ZeroRemainingRouterLicenseSize:
        raise err_license_limit_reached('Remaining license size is 0.')
    except error.InvalidEmailAddr:
        raise err_invalid_email_address
    except (error.InvalidPhoneNumber, error.MsmiInvalidPhoneNumber):
        raise err_invalid_phone_number
    except error.MsmiValueTooLong as e:
        raise err_sms_too_long(e.detail)
    except error.RouterSubscriptionNotFound:
        raise err_subscription_not_found


# ===============================================================================
# FAMILY RULES API
# ===============================================================================
@spec.GET
def get_profile_uuids(p):
    operator = context.operator

    # Input parameters check
    p.must_match(p.has_no_other('extref'))
    p.must_match(p.has('extref'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))

    extref = p.get('extref')
    try:
        valid.validate_customer_extref(extref)
    except error.InvalidCustomerExtref:
        raise err_invalid_customer_extref

    try:
        biz.get_customer(context.operator.id, extref, include_fate_subs=False)
    except error.DbObjectNotFound:
        spec.raise_db_error('Customer')

    return biz.get_customer_profile_uuids(context.operator.id, extref)


@spec.GET(block_non_operator_rd_users=True)
@_handle_server_busy
def get_profile_data(p):
    operator = context.operator

    # Input parameters check
    p.must_match(p.has_no_other('extref', 'profile_uuid'))
    p.must_match(p.has('extref', 'profile_uuid'))
    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('profile_uuid', util.to_uuid))

    extref = p.get('extref')
    profile_uuid = p.get('profile_uuid')
    try:
        valid.validate_customer_extref(extref)
    except error.InvalidCustomerExtref:
        raise err_invalid_customer_extref

    try:
        biz.get_customer(context.operator.id, extref, include_fate_subs=False)

    except error.DbObjectNotFound:
        spec.raise_db_error('Customer')

    try:
        profile_data = biz.get_profile_data(context.operator.id, extref, profile_uuid)
    except error.DGPProfileNotFound:
        raise err_profile_not_found

    return profile_data


# ===============================================================================
# Internal functions
# ===============================================================================
def _create_oneid_customer(p):
    oneid_uuid = p.get('oneid_uuid', util.to_uuid, None)

    if not oneid_uuid:
        _must_match_name_customer_params(p)

    extref = p.get('extref', util.to_non_empty_str)
    username = p.get('username', util.to_non_empty_str)
    email_addr = p.get('email_addr', util.to_non_empty_str)
    phone_number = p.get('phone_number', util.to_non_empty_str)
    first_name = p.get('first_name', util.to_non_empty_str)
    last_name = p.get('last_name', util.to_non_empty_str)
    user_locale = p.get('user_locale', util.to_non_empty_str)
    send_email = p.get('send_email', util.to_bool, None)
    send_sms = p.get('send_sms', util.to_bool, None)

    try:
        return biz.create_oneid_customer(
                context.operator_id,
                extref,
                constant.ONEID_NAMER.API,
                username=username,
                email_addr=email_addr,
                phone_number=phone_number,
                first_name=first_name,
                last_name=last_name,
                locale=user_locale,
                send_email=send_email,
                send_sms=send_sms,
                oneid_uuid=oneid_uuid,
                unique_username=True)
    except Exception as e:
        _handle_create_name_oneid_customer_exception(e, p)


def _name_customer(p, send_dp_events=True):
    oneid_uuid = p.get('oneid_uuid', util.to_uuid, None)

    if not oneid_uuid:
        _must_match_name_customer_params(p)

    extref = p.get('extref', util.to_non_empty_str)
    username = p.get('username', util.to_non_empty_str)
    email_addr = p.get('email_addr', util.to_non_empty_str)
    phone_number = p.get('phone_number', util.to_non_empty_str)
    first_name = p.get('first_name', util.to_non_empty_str)
    last_name = p.get('last_name', util.to_non_empty_str)
    user_locale = p.get('user_locale', util.to_non_empty_str)
    send_email = p.get('send_email', util.to_bool, None)
    send_sms = p.get('send_sms', util.to_bool, None)

    try:
        user = biz.name_customer_register(context.operator_id,
                                          extref,
                                          constant.ONEID_NAMER.API,
                                          username=username,
                                          email_addr=email_addr,
                                          phone_number=phone_number,
                                          first_name=first_name,
                                          last_name=last_name,
                                          locale=user_locale,
                                          send_email=send_email,
                                          send_sms=send_sms,
                                          oneid_uuid=oneid_uuid,
                                          unique_username=True,
                                          deletion_source=constant.DELETE_EVENT_SOURCE.operator)

        biz.update_circle_user(operator_id=context.operator_id, extref=extref, oneid_uuid=user.oneid_uuid)

        if send_dp_events:
            dpapiserv.send_name_customer_event(
                operator_id=context.operator_id,
                extref=extref, version=dpserv.COMPONENT_VERSION.v3,
                password=getattr(user, 'password', None),
                confirmation=getattr(user, 'confirmation', None),
                is_confirmed=getattr(user, 'is_confirmed', None),
                has_password=getattr(user, 'has_password', None),
                id_type=getattr(user, 'ups_id_type', None),
                send_email=True
            )

        # This event should be force-sent regardless of `send_dp_events` flag.
        if getattr(user, 'converted_from_subuser', False) \
                and not getattr(user, 'was_orphaned_subuser', False)\
                and getattr(user, 'previous_group_owner', None):
            dpapiserv.send_add_or_remove_user_from_customer(
                operator_id=context.operator_id,
                extref=user.previous_group_owner.extref,
                version=dpserv.COMPONENT_VERSION.v3,
                is_removed=True,
                subuser_uuid=user.oneid_uuid,
                terminated_licenses=getattr(user, 'terminated_licenses', None),
            )

        return user
    except Exception as e:
        _handle_create_name_oneid_customer_exception(e, p)


def _handle_create_name_oneid_customer_exception(e, p):
    oneid_uuid = p.get('oneid_uuid', util.to_uuid, None)
    extref = p.get('extref', util.to_non_empty_str)
    username = p.get('username', util.to_non_empty_str)
    email_addr = p.get('email_addr', util.to_non_empty_str)
    phone_number = p.get('phone_number', util.to_non_empty_str)

    masked_email_addr = genserv.mask_sensitive_info(email_addr, SENSITIVE_TARGET.email_addr)
    masked_phone_number = genserv.mask_sensitive_info(phone_number, SENSITIVE_TARGET.phone_number)
    masked_username = genserv.mask_sensitive_info(username, SENSITIVE_TARGET.username)

    try:
        raise e
    except error.InvalidLocale:
        raise err_invalid_locale
    except error.DbObjectNotFound:
        spec.raise_db_error('Customer')
    except error.InvalidUserDetails as e:
        raise err_invalid_user_details(e.oneid_error)
    except error.CustomerNameConstraint as e:
        raise err_naming_constraint_error(str(e))
    except error.UserCreationConstraint as e:
        raise err_naming_constraint_error(str(e))
    except error.CustomerAlreadyNamed:
        raise err_customer_already_named
    except error.OneIdUserNotFound as e:
        raise err_does_not_exist(str(e))
    except error.IdpUpdateGroupQuotaError:
        raise err_incomplete_update
    except (error.OpiGroupUserAlreadyExists, error.OneIdUserReservedByAffiliateOperator):
        user_id = username or email_addr or phone_number
        masked_user_id = masked_username or masked_email_addr or masked_phone_number

        msg = 'User %r already exists in tenant group and cannot be created again.'
        err_msg = msg % user_id
        masked_err_msg = msg % masked_user_id

        err = err_group_user_already_exists(masked_err_msg)
        err.error_msg_in_resp = err_msg
        raise err
    except error.OneIdParamMismatch as e:
        err = err_param_mismatch('ParamMismatch: {}'.format(str(e.masked_errmsg)))
        err.error_msg_in_resp = str(e)
        raise err
    except error.OneIdUserIsNotAvailable as e:
        raise err_username_already_used(str(e))
    except error.OneIdPhoneNumberAlreadyUsed as e:
        raise err_phone_number_already_used(str(e))
    except error.OneIdEmailAlreadyUsed as e:
        raise err_email_address_already_used(str(e))
    except error.OpiUserCustomerExtrefConflict as e:
        err_msg = 'User account already exists with a different extref. %s' % e
        raise err_extref_mismatch(err_msg)
    except error.CustomerOneIdAlreadyLinked as e:
        exception_type = type(e).__name__
        other_user = e.other_cust  # Can be a customer or subuser
        user_extref = '<unknown>'

        if other_user and hasattr(other_user, 'extref'):
            user_extref = other_user.extref

        default_params = {
            'username': p.get('username'),
            'email_addr': p.get('email_addr'),
            'phone_number': p.get('phone_number'),
            'extref': user_extref,
        }

        masked_params = {
            'username': masked_username,
            'email_addr': masked_email_addr,
            'phone_number': masked_phone_number,
            'extref': user_extref,
        }

        if oneid_uuid:
            err_msg = 'User with UUID %s is already used' % oneid_uuid

            raise err_user_already_used(err_msg)

        if e.phone_number:
            err_msg = ONEID_VALIDATION_ERRORS.get(exception_type, {}).get('phone_number', '')
            err = err_phone_number_already_used(err_msg.format(**masked_params))
        elif e.email_addr:
            err_msg = ONEID_VALIDATION_ERRORS.get(exception_type, {}).get('email_addr', '')
            err = err_email_address_already_used(err_msg.format(**masked_params))
        else:
            default_params['e_username'] = e.username
            masked_params['e_username'] = genserv.mask_sensitive_info(e.username, SENSITIVE_TARGET.username)
            err_msg = ONEID_VALIDATION_ERRORS.get(exception_type, {}).get('username', '')
            err = err_username_already_used(err_msg.format(**masked_params))

        err.error_msg_in_resp = err_msg.format(**default_params)
        raise err

    except error.OneIdOpIdpCreateCustomerSACustomerExtrefDifferentFromOneIdExtref as e:
        # AP-3425
        err_msg = 'Error creating customer. %s' % e
        raise err_error_creating_customer(err_msg)
    except error.OneIdUserNotFoundDuringNameCustomer as e:
        exception_type = type(e).__name__
        default_params = {
            'email_addr': p.get('email_addr'),
            'username': p.get('username'),
            'phone_number': p.get('phone_number'),
            'extref': extref,
        }

        masked_params = {
            'email_addr': masked_email_addr,
            'username': masked_username,
            'phone_number': masked_phone_number,
            'extref': extref,
        }

        if oneid.is_using_op_idp(context.operator):
            # E265 block comment should start with '# 'happens when email_addr given can't search for an existing oneid account by email_addr in the 'recovery logic'.
            err_msg = ONEID_VALIDATION_ERRORS.get(exception_type, {}).get('opidp', '')
            err = err_error_creating_customer(err_msg.format(**masked_params))
            err.error_msg_in_resp = err_msg.format(**default_params)
            raise err
        else:
            # happens when extref given can't search for an existing oneid account by extref in the 'recovery logic'.
            err_msg = ONEID_VALIDATION_ERRORS.get(exception_type, {}).get('fsidp', '')
            masked_err_msg = err_msg
            search_by = e.search_by

            if search_by == 'username':
                field_name = 'Username'
                err_msg = err_msg.format(**{'field': field_name, 'field_value': p.get('username')})
                masked_err_msg = masked_err_msg.format(**{'field': field_name, 'field_value': masked_username})

            if search_by == 'email_addr':
                field_name = 'Email address'
                err_msg = err_msg.format(**{'field': field_name, 'field_value': p.get('email_addr')})
                masked_err_msg = masked_err_msg.format(**{'field': field_name, 'field_value': masked_email_addr})

            if search_by == 'phone_number':
                field_name = 'Phone number'
                err_msg = err_msg.format(**{'field': field_name, 'field_value': p.get('phone_number')})
                masked_err_msg = masked_err_msg.format(**{'field': field_name, 'field_value': masked_phone_number})

            err = err_error_creating_customer(masked_err_msg)
            err.error_msg_in_resp = err_msg
            raise err


def _must_match_name_customer_params(p):
    if oneid.is_using_op_idp(context.operator):
        p.must_match(p.has('extref', 'first_name'))
    else:
        p.must_match(p.has_any('email_addr', 'phone_number'))
        p.must_match(p.has('extref', 'first_name'))

    p.must_match(p.can_convert('extref', util.to_non_empty_str))
    p.must_match(p.can_convert('username', util.to_non_empty_str))
    p.must_match(p.can_convert('first_name', util.to_non_empty_str))
    p.must_match(p.can_convert('last_name', util.to_non_empty_str))

    if bool(p.has('phone_number')):
        p.must_match(p.can_convert('phone_number', util.to_non_empty_str))
        p.must_match(p.can_convert('send_sms', util.to_bool))

    if bool(p.has('email_addr')):
        p.must_match(p.can_convert('email_addr', util.to_non_empty_str))
        p.must_match(p.can_convert('send_email', util.to_bool))

    if bool(p.has('user_locale')):
        p.must_match(p.can_convert('user_locale', util.to_non_empty_str))


def _get_customer_data(extref=None, *, db_cust=None):
    if (extref is None) == (db_cust is None):
        raise ValueError('Either extref or db_cust must be provided')

    if db_cust is None:
        db_cust = custserv.get_customer(context.operator, extref=extref)

    cust = conv.convert_customer(db_cust)
    return _to_customer_data(cust)


def _get_license_data(extref, license_uuid):
    license = biz.get_license(context.operator.id, extref, license_uuid)
    return _to_license_data(license)


def _format_merge_results(results):
    def _map_err(err):
        from safeavenue.api.service_v3_profile import err_generic_profile_count_limit_reached
        if isinstance(err, error.LicenseNotEnough):
            return err_merge_not_enough_license_size(err)
        elif isinstance(err, error.DbObjectNotFound):
            error_msg = f'Customer with extref={err.attrs.get("extref")} does not exist'
            return spec._err_does_not_exist(error_msg)
        elif isinstance(err, error.ProductSubscriptionNotFound):
            return err_product_subscription_not_found(err)
        elif isinstance(err, error.PasswordPrivacyFeatureEnabled):
            return err_password_privacy_feature_enabled(err)
        elif isinstance(err, error.GenericProfileCountReachLimit):
            return err_generic_profile_count_limit_reached(err)
        elif isinstance(err, error.CustomerTypeNotMatched):
            return err_customer_type_not_matched(err)
        elif isinstance(err, error.MovedCustomerHasRouter):
            return err_moved_customer_has_router(err)
        elif isinstance(err, error.TargetCustomerVpnDisabled):
            return err_target_customer_vpn_disabled(err)
        elif isinstance(err, error.VpnFeatureNotCompatible):
            return err_vpn_feature_not_compatible(err)

        return err_error_merging_customer(err)

    return _to_batch_results(results, _map_err)


def _to_customer_data(cust):
    dct_cust = {
        'extref': cust['extref'],
        'license_size': cust['license_size'],
        'privacy_license_size': cust['privacy_license_size'],
        'password_license_size': cust['password_license_size'],
        'router_license_size': cust['router_license_size'],
        'vpn_feature': cust['vpn_feature'],
        'oneid_uuid': cust['oneid_uuid'],
        'status': cust['status'],
        'customer_type': cust['customer_type'],
        'expiry_date': cust['expiry_date'],
        'created_date': cust['created_date'],
        'status_date': cust['status_date'],
        'first_login_date': cust['first_login_date'],
        'quota': 0,
        'customer_identifier': cust['customer_identifier'],
        'total_quota_blocks': 0,
        'total_unused_blocks': 0,
        'owner_quota_blocks': 0,
    }

    return dct_cust


def _to_license_data(lic):
    return {
        'product_code': lic['product_code'],
        'device_type_code': lic['device_type_code'],
        'device_name': lic['device_name'],
        'license_uuid': lic['license_uuid'],
        'license_status': lic['status'],
        'subscription_id': lic['license_identifier'],
        'installer_key': lic['license_key'],
        'installer_url': lic['installer_url'],
        'created_date': lic['created_date'],
        'status_date': lic['status_date'],
    }


def _to_licenses(liclist, *, license_usage, additional_license_data):
    licenses = []
    for lic in liclist:
        license_data = _to_license_data(conv.convert_license(lic))
        license_uuid = license_data['license_uuid']
        usage = license_usage[license_uuid]
        license_data['oneid_uuid'] = usage['oneid_uuid']
        license_data['current_user_type'] = usage['current_user_type']
        additional_data = additional_license_data.get(license_uuid)
        if additional_data:
            license_data['app_client_uuid'] = additional_data.get('app_client_uuid')
        else:
            license_data['app_client_uuid'] = None
        licenses.append(license_data)

    return licenses


def _to_subscription_data(sub):

    supported_products = (
        constant.FATE_MODE_PRODUCT_CONFIG.password,
        constant.FATE_MODE_PRODUCT_CONFIG.router,
        constant.FATE_MODE_PRODUCT_CONFIG.unified,
    )
    data = {}

    for supported_product_name in supported_products:
        product_sub = sub[supported_product_name]
        if 'subscription_id' in product_sub.keys() and product_sub['subscription_id']:
            product_variant = product_sub['product_variant']
            data.update({
                supported_product_name: {
                    'subscription_id': product_sub['subscription_id'],
                    'product_variant': product_variant,
                    'feature_sets': _get_feature_sets(product_variant),
                }
            })
        else:
            data.update({supported_product_name: None})

    # TODO: To be updated when we have SECURITY subscription in ENTS
    # For the time being, return the same UNIFIED subscription data for SECURITY
    data[constant.PRODUCT_CATEGORY.SECURITY.lower()] = data.get(constant.FATE_MODE_PRODUCT_CONFIG.unified)

    return data


def _get_feature_sets(product_variant):
    fate_config = fateserv.get_operator_fate_config(context.operator)
    product_variant_cfg = fate_config.get('product_variants', {}).get(product_variant, {})

    if not product_variant_cfg:
        return {}

    feature_sets = product_variant_cfg.get('feature_sets', {})
    for fset_name in feature_sets.keys():
        fset = feature_sets[fset_name]
        feature_sets[fset_name] = {
            # Keeping only 'features'
            'features': copy.deepcopy(fset.get('features'))
        }

    return feature_sets


def _v3_or_v3f():
    version = context.operator.config.get('iframe_version')
    return version if version == 'v3f' else 'v3'


def _must_match_set_customer_tag_fields(p, validate_extref=True):
    accepted_fields = ['label', 'value', 'free_form']

    if validate_extref:
        accepted_fields.append('extref')
        p.must_match(p.has('extref'))
        p.must_match(p.can_convert('extref', util.to_non_empty_str))

    p.must_match(p.has_no_other(*accepted_fields))
    p.must_match(p.has('label', 'value'))
    p.must_match(p.can_convert('value', util.to_non_empty_str))
    p.must_match(p.can_convert('label', util.to_non_empty_str))
    p.must_match(p.can_convert('free_form', util.to_bool))


def _must_match_delete_customer_tag_fields(p, validate_extref=True):
    accepted_fields = ['label', 'value']

    if validate_extref:
        accepted_fields.append('extref')
        p.must_match(p.has('extref'))
        p.must_match(p.can_convert('extref', util.to_non_empty_str))

    p.must_match(p.has_no_other(*accepted_fields))
    p.must_match(p.has('label'))
    p.must_match(p.can_convert('label', util.to_non_empty_str))

    if p.has('value'):
        p.must_match(p.can_convert('value', util.to_non_empty_str))


def _validate_and_get_valid_custtags(tags, single_tag_validation_fn):
    validation_errors = []
    valid_tags = []
    for index, tag in enumerate(tags):
        try:
            params = util.ParamExpr(tag)
            single_tag_validation_fn(params)
            tag.update({'id': index})
            valid_tags.append(tag)
        except util.InvalidParamExpr as e:
            validation_errors.append(DotDict(id=index, ok=False, data=None, error=spec._err_parameters_not_match(e)))

    return valid_tags, validation_errors


def _to_batch_custtag_results(db_results, validation_errors, map_error_fn):

    def merge_results(db_results, validation_errors):
        merged = []

        while db_results and validation_errors:
            if db_results[0].id < validation_errors[0].id:
                merged.append(db_results.pop(0))
            else:
                merged.append(validation_errors.pop(0))
        return merged + db_results + validation_errors

    results = merge_results(db_results, validation_errors)
    return _to_batch_results(results, map_error_fn)


def _to_batch_results(results, map_error_fn):
    errors = [r for r in results if not r.ok]
    batch_results = []
    for result in results:
        if result.ok:
            result_content = spec.get_ok_content(result.data)
        else:
            err = map_error_fn(result.error)
            result_content = spec.get_error_content(err)
        batch_results.append(result_content)

    data = {} if not errors else None
    error_dict = None if not errors else spec.get_error_dict(err_incomplete_update)

    return data, error_dict, batch_results


def _validate_cust_tags_limit(tags):
    if not tags:
        return

    if not isinstance(tags, str):
        # XXX: in case of application/json, we convert tags object back to string
        # and use its length to validate to roughly conform to spec
        tags = json.dumps(tags)

    if len(tags) > CUSTOMER_TAGS_MAX_CHARS:
        raise err_payload_too_large
