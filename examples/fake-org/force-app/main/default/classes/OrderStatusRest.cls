@RestResource(urlMapping='/orderstatus/*')
global class OrderStatusRest {
    @HttpGet
    global static String get() {
        String num = RestContext.request.params.get('number');
        Order o = [SELECT Status FROM Order WHERE OrderNumber = :num LIMIT 1];
        return o.Status;
    }
}
