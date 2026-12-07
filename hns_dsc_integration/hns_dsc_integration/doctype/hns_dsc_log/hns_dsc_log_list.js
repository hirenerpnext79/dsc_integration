frappe.listview_settings['Hns DSC Log'] = {
    onload: function(listview) {
		listview.page.clear_primary_action();
        setTimeout(() => {
            $('.primary-action').hide();
        }, 10);
	}
};