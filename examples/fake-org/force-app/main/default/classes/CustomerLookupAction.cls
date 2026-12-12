public with sharing class CustomerLookupAction {
    public class Request {
        @InvocableVariable(required=true) public String email;
    }
    public class Result {
        @InvocableVariable public String contactId;
        @InvocableVariable public String phone;
    }

    @InvocableMethod(label='Look up customer by email')
    public static List<Result> run(List<Request> requests) {
        List<Result> out = new List<Result>();
        for (Request r : requests) {
            Contact c = ContactFinder.byEmail(r.email);
            Result res = new Result();
            if (c != null) { res.contactId = c.Id; res.phone = c.Phone; }
            out.add(res);
        }
        return out;
    }
}
