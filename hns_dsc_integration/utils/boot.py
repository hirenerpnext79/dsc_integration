import frappe

def extend_bootinfo(bootinfo):
    try:
        format_settings = frappe.get_all("Hns DSC Format Setting",filters={'is_active': True},fields=["ref_doctype"], ignore_permissions=True)
        bootinfo.dsc_supported_doctypes = [d.ref_doctype for d in format_settings]
    except Exception as e:
        frappe.log_error('Hns DSC Integration: Bootinfo Error', str(e))
        bootinfo.dsc_supported_doctypes = []