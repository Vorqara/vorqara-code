function runUserExpression(req) {
  return eval(req.query.expression);
}
